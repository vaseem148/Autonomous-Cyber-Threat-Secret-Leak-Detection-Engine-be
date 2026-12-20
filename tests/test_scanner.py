"""The scanner: what it finds, how sure it is, and what it never shows.

Every key is made when a test runs, so that this file contains none, not even one that is harmless."""

import ast
import base64
import json
import random
import re
import sys
import time
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.scanner import corpus, kashif, texts
from app.scanner.kashif import Finding, scan_text
from app.scanner.samples import samples

KEY = b"k" * 32


def made(rule: str, seed: int = 1) -> str:
    return corpus.new_secret(random.Random(f"{rule}:{seed}"), rule)


def only(text: str, path: str = "config/live.env") -> Finding:
    findings = scan_text(text, path)
    assert len(findings) == 1, [f.rule for f in findings]
    return findings[0]


def encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# -- formats -----------------------------------------------------------------------------------

# These have no prefix of their own. Only the name of the variable says what they are.
NAMES = {
    "aws_secret_key": "AWS_SECRET_ACCESS_KEY",
    "cloudflare_token": "CLOUDFLARE_API_TOKEN",
    "datadog_api_key": "DD_API_KEY",
    "twilio_auth_token": "TWILIO_AUTH_TOKEN",
    "generic_password": "PAYROLL_PASSWORD",
    "generic_api_key": "PARTNER_API_KEY",
}


@pytest.mark.parametrize("rule", sorted(kashif.RULES))
def test_every_kind_of_key_is_found_at_its_place(rule: str) -> None:
    value = made(rule)
    text = f"# settings\n{NAMES.get(rule, 'SERVICE_VALUE')}='{value}'\n"
    findings = [f for f in scan_text(text, "deploy/live.env") if f.rule == rule]
    assert findings, [f.rule for f in scan_text(text, "deploy/live.env")]
    finding = findings[0]
    lines = text.split("\n")
    shown = "\n".join(lines[finding.line - 1 :])[finding.column - 1 :][: finding.length]
    assert finding.line >= 2 if "\n" in value else finding.line == 2
    assert shown.strip() and shown in text
    assert kashif.RULES[rule].name and kashif.RULES[rule].provider


def test_a_wrong_checksum_shows_that_a_token_was_made_up() -> None:
    real = made("github_pat")
    wrong = real[:-1] + ("a" if real[-1] != "a" else "b")
    first, second = only(f"TOKEN={real}"), only(f"TOKEN={wrong}")
    assert (first.facts["checksum"], second.facts["checksum"]) == ("valid", "invalid")
    assert first.verdict == "leak" and first.probability > second.probability


def test_the_two_halves_of_an_aws_key_are_one_secret() -> None:
    key_id, secret = made("aws_access_key"), made("aws_secret_key")
    found = scan_text(f"AWS_ACCESS_KEY_ID={key_id}\nAWS_SECRET_ACCESS_KEY={secret}\n", ".env")
    assert [f.line for f in found] == [1, 2]
    assert len({f.identity for f in found}) == len({f.probability for f in found}) == 1
    assert re.fullmatch(r"\d{12}", found[0].facts["aws_account"])


def test_a_database_address_names_its_server_but_not_its_password() -> None:
    address = made("database_url")
    finding = only(f"ORDERS_DSN={address}")
    assert finding.rule == "database_url" and finding.verdict == "leak"
    assert finding.facts["host"] in address
    password = re.search(r"//[^:]+:([^@]+)@", address)
    assert password and password[1] not in json.dumps([finding.mask, finding.facts])


# -- hidden secrets ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("hide", "layer"),
    [
        (lambda v: f'const config = atob("{encoded(json.dumps({"token": v}))}");', "base64"),
        (lambda v: f'blob = bytes.fromhex("{f"token={v}".encode().hex()}")', "hex"),
        (lambda v: f'const t = "{v[:9]}" + "{v[9:25]}" +\n  "{v[25:]}";', "joined"),
        (
            lambda v: f"https://x.internal/hook?next={quote(f'https://a/?token={v}', safe='')}",
            "percent",
        ),
        (
            lambda v: f"apiVersion: v1\nkind: Secret\ndata:\n  RELEASE_TOKEN: {encoded(v)}\n",
            "kubernetes_secret",
        ),
    ],
)
def test_a_hidden_token_is_found_with_the_way_it_was_hidden(hide, layer: str) -> None:  # type: ignore[no-untyped-def]
    token = made("github_pat")
    text = hide(token)
    findings = [f for f in scan_text(text, "src/release.js") if f.rule == "github_pat"]
    assert len(findings) == 1 and findings[0].secret == token
    assert any(layer in name for name in findings[0].layers), findings[0].layers
    assert set(findings[0].layers) <= set(kashif.LAYERS)
    assert token not in kashif.redact(text, findings)


def test_secrets_are_found_behind_two_layers_and_never_loop() -> None:
    token = made("npm_token")
    inner = encoded(f'{{"auth": "{encoded(f"token={token}")}"}}')
    findings = scan_text(f"kind: Secret\ndata:\n  npmrc: {inner}\n", "deploy/secret.yaml")
    assert token in {f.secret for f in findings}
    deep = token
    for _ in range(12):
        deep = encoded(f"x={deep}")
    assert all(len(f.layers) <= kashif.MAX_DEPTH + 1 for f in scan_text(f"v={deep}"))


# -- look-alikes -------------------------------------------------------------------------------


def test_the_three_samples_of_the_website() -> None:
    leaks = {
        s.key: [f for f in scan_text(s.text, s.path) if f.verdict == "leak"] for s in samples()
    }
    assert {key: len(found) for key, found in leaks.items()} == {
        "config": 3,
        "lookalikes": 0,
        "hidden": 3,
    }
    tempting = next(s for s in samples() if s.key == "lookalikes")
    assert sum(f.regex_hit for f in scan_text(tempting.text, tempting.path)) >= 3


def test_a_secret_beside_its_public_half_is_still_a_secret() -> None:
    """Every second settings file has the two next to each other."""
    public = corpus.example_value(random.Random(3), "publishable")
    secret = made("stripe_live_key")
    for first, second in (("PUBLISHABLE", "SECRET"), ("SECRET", "PUBLISHABLE")):
        value = {"PUBLISHABLE": public, "SECRET": secret}
        text = f"STRIPE_{first}_KEY={value[first]}\nSTRIPE_{second}_KEY={value[second]}\n"
        judged = {f.rule: f.verdict for f in scan_text(text, "shop/.env.production")}
        assert judged.pop("stripe_live_key") == "leak"
        assert set(judged.values()) <= {"ignored"}


def test_a_private_key_beside_its_certificate_is_still_a_secret() -> None:
    certificate = "-----BEGIN CERTIFICATE-----\n" + "QUJD" * 16 + "\n-----END CERTIFICATE-----\n"
    key = made("private_key").rstrip("\n") + "\n"
    for text in (key + certificate, certificate + key):
        leaks = [f.rule for f in scan_text(text, "deploy/tls/server.pem") if f.verdict == "leak"]
        assert leaks == ["private_key"]


def test_the_same_key_counts_less_in_the_documentation() -> None:
    value = made("sendgrid_key")
    live = only(f"MAIL_KEY={value}", "services/mail/.env.production")
    example = only(f"# Example, replace it with your own key\nMAIL_KEY={value}", "docs/setup.md")
    assert live.probability > 0.9
    assert example.probability < 0.5
    assert any(r.weight < 0 for r in example.reasons)


def test_code_without_secrets_stays_quiet() -> None:
    rng = random.Random(5)
    leaks = [
        f
        for _ in range(150)
        for language in corpus.LANGUAGES
        for snippet in [corpus.clean(rng, language=language)]
        for f in scan_text(snippet.text, snippet.path)
        if f.verdict == "leak"
    ]
    assert not leaks


def test_it_is_far_more_often_right_than_a_list_of_patterns() -> None:
    """On the code of a company that the training never saw: other templates, names and wording."""
    rng = random.Random(11)
    rules = [r for r in kashif.RULES if r != "stripe_test_key"]
    tally = {"kashif": [0, 0], "patterns": [0, 0]}
    real = 0
    for number in range(1200):
        language = rng.choice(corpus.LANGUAGES)
        if number % 6 == 0:
            rule = rng.choice(rules)
            snippet = corpus.leak(rng, rule, corpus.new_secret(rng, rule), language=language)
        else:
            snippet = corpus.lookalike(rng, language=language)
        identities = {p.identity for p in snippet.planted if p.real}
        real += len(identities)
        found = scan_text(snippet.text, snippet.path)
        for method, flagged in (
            ("kashif", {f.identity for f in found if f.verdict == "leak"}),
            ("patterns", {f.identity for f in found if f.regex_hit}),
        ):
            tally[method][0] += len(flagged & identities)
            tally[method][1] += len(flagged - identities)

    def precision(method: str) -> float:
        right, wrong = tally[method]
        return right / (right + wrong)

    assert precision("kashif") > 0.85 and precision("kashif") > 3 * precision("patterns")
    assert tally["kashif"][0] / real > 0.8
    assert tally["kashif"][0] >= tally["patterns"][0]


# -- promises ----------------------------------------------------------------------------------


def test_a_plain_list_of_patterns_never_sees_more() -> None:
    """Otherwise the comparison with such a list would be unfair."""
    plain = (r"\bAKIA[A-Z2-7]{16}\b", r"\bghp_[0-9A-Za-z]{36}\b", r"\bsk_live_[0-9A-Za-z]{24,}\b")
    rng, seen = random.Random(3), 0
    for _ in range(600):
        snippet = corpus.lookalike(rng, language=rng.choice(corpus.LANGUAGES))
        hits = {f.secret for f in scan_text(snippet.text, snippet.path) if f.regex_hit}
        for pattern in plain:
            for match in re.finditer(pattern, snippet.text):
                seen += 1
                assert match[0] in hits, snippet.path
    assert seen > 10


@given(st.text(max_size=400))
def test_no_text_breaks_it(text: str) -> None:
    for finding in scan_text(text, "notes.txt"):
        assert 1 <= finding.line <= text.count("\n") + 1
        assert 0.0 <= finding.probability <= 1.0
        assert finding.rule in kashif.RULES


@given(
    rule=st.sampled_from(sorted(kashif.RULES)),
    seed=st.integers(0, 10_000),
    before=st.text(max_size=30),
    after=st.text(max_size=30),
)
def test_a_report_never_contains_the_secret(rule: str, seed: int, before: str, after: str) -> None:
    value = made(rule, seed)
    text = f"{before}\nSERVICE_TOKEN={value}\n{after}"
    for finding in scan_text(text, "app.env"):
        public = asdict(finding)
        raw = [public.pop("secret"), public.pop("identity")]
        assert len(finding.mask.replace("•", "")) <= 8
        for told in (repr(finding), json.dumps(public)):
            assert not any(len(value) > 12 and value in told for value in raw)


@pytest.mark.parametrize(
    "text",
    [
        "a" * 200_000,
        "A1b2" * 50_000,
        "password=" * 22_000,
        "://:@" * 40_000,
        '"a"+' * 50_000,
        "%41" * 66_000,
        "-----BEGIN PRIVATE KEY-----" * 7_000,
        "eyJ" + "a." * 100_000,
    ],
    ids=["one letter", "mixed", "names", "addresses", "joined", "percent", "pem", "jwt"],
)
def test_a_hostile_line_does_not_stop_it(text: str) -> None:
    start = time.perf_counter()
    scan_text(text)
    assert time.perf_counter() - start < 10


def test_fingerprints_recognise_a_secret_without_telling_it() -> None:
    value = made("github_pat")
    ours = kashif.fingerprint(value, KEY)
    assert ours == kashif.fingerprint(value, KEY) and re.fullmatch(r"[0-9a-f]{32}", ours)
    assert ours != kashif.fingerprint(value, b"z" * 32) != kashif.fingerprint(value + "x", KEY)


def test_the_same_text_gives_the_same_answer() -> None:
    sample = samples()[2]
    assert samples()[2] == sample
    assert scan_text(sample.text, sample.path) == scan_text(sample.text, sample.path)


def test_redacting_keeps_the_lines_and_hides_every_copy() -> None:
    value = made("github_pat")
    text = f"first\nTOKEN={value}\nlast, and again: {value}\n"
    safe = kashif.redact(text, scan_text(text))
    assert value not in safe and safe.count("\n") == text.count("\n")
    assert safe.startswith("first\nTOKEN=") and kashif.mask_of(value) in safe


def test_the_file_works_alone_on_an_old_python() -> None:
    source = Path(kashif.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 9))
    used = {
        name.split(".")[0]
        for node in ast.walk(tree)
        for name in (
            [alias.name for alias in node.names]
            if isinstance(node, ast.Import)
            else [node.module or ""]
            if isinstance(node, ast.ImportFrom)
            else []
        )
    }
    assert used <= sys.stdlib_module_names


def test_everything_that_it_says_has_words_in_both_languages() -> None:
    assert set(texts.RULE_TEXT) == set(kashif.RULES)
    assert set(texts.REASON_TEXT) == set(kashif.FEATURES) == set(kashif.WEIGHTS)
    assert set(texts.LAYER_TEXT) == set(kashif.LAYERS)
    assert set(texts.FACT_TEXT) == set(kashif.FACTS)
    arabic = re.compile(r"[\u0600-\u06ff]")
    for name, (en, ar) in {**texts.RULE_TEXT, **texts.LAYER_TEXT, **texts.FACT_TEXT}.items():
        assert en and arabic.search(ar) and not arabic.search(en), name
    for key in kashif.FEATURES:
        told = {texts.reason_text(key, sign) for sign in (1.0, -1.0)}
        assert len(told) == 2 and all(arabic.search(ar) for _, ar in told), key
