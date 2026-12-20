#!/usr/bin/env python3
"""Kashif finds secrets that leaked into code, and says how sure it is and why.

This is one file for Python 3.9 or newer, without any other package:

    python kashif.py scan .              the files of this folder
    python kashif.py scan --history      every commit, also what was deleted later
    python kashif.py install-hook        stop a secret before it is committed

1. Patterns find strings with the shape of a key: about 40 providers, passwords and private keys. They
   are also found behind base64, hex, percent-encoding, Kubernetes secrets and joined strings.
2. A logistic regression turns the shape of the string, the file it is in and the words around it into
   the probability that it is a real secret. Its weights are in this file, so nothing is sent anywhere,
   and the share of every feature in the result is the reason that people get to read.

The raw value never leaves the process. Reports show a mask (first and last four characters), the
position and, for an upload, an HMAC fingerprint that only the owner of the key can compute.
"""

# ruff: noqa: UP017, SIM905
# The file has to run on Python 3.9, where datetime.UTC does not exist, and lists of words are easier
# to read and to change as text.

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import hashlib
import hmac
import io
import json
import math
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from itertools import accumulate
from typing import Any

VERSION = "1.0.0"
MAX_DEPTH = 3  # a base64 string in a joined string in a Kubernetes secret
MAX_FILE = 2_000_000  # bytes; larger files are data, not code
MAX_HITS = 5_000  # per text, against files made to keep a scanner busy
LEAK, REVIEW = 0.5, 0.15  # limits of the verdicts


# -- what the scanner knows --------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    key: str
    provider: str
    name: str


RULES: dict[str, Rule] = {
    key: Rule(key, provider, name)
    for key, provider, name in (
        ("aws_access_key", "AWS", "AWS access key"),
        ("aws_secret_key", "AWS", "AWS secret access key"),
        ("gcp_service_account", "Google Cloud", "Google Cloud service account"),
        ("google_api_key", "Google", "Google API key"),
        ("google_oauth_secret", "Google", "Google OAuth client secret"),
        ("azure_storage_key", "Microsoft Azure", "Azure storage key"),
        ("azure_client_secret", "Microsoft Azure", "Azure client secret"),
        ("github_pat", "GitHub", "GitHub token"),
        ("gitlab_pat", "GitLab", "GitLab token"),
        ("npm_token", "npm", "npm token"),
        ("pypi_token", "PyPI", "PyPI token"),
        ("dockerhub_pat", "Docker Hub", "Docker Hub token"),
        ("cloudflare_token", "Cloudflare", "Cloudflare token"),
        ("terraform_token", "HashiCorp", "Terraform Cloud token"),
        ("vault_token", "HashiCorp", "Vault token"),
        ("stripe_live_key", "Stripe", "Stripe live key"),
        ("stripe_test_key", "Stripe", "Stripe test key"),
        ("stripe_webhook_secret", "Stripe", "Stripe webhook secret"),
        ("database_url", "Database", "Database address with password"),
        ("slack_bot_token", "Slack", "Slack token"),
        ("slack_app_token", "Slack", "Slack app token"),
        ("slack_webhook", "Slack", "Slack webhook address"),
        ("telegram_bot_token", "Telegram", "Telegram bot token"),
        ("twilio_auth_token", "Twilio", "Twilio auth token"),
        ("sendgrid_key", "SendGrid", "SendGrid key"),
        ("mailgun_key", "Mailgun", "Mailgun key"),
        ("datadog_api_key", "Datadog", "Datadog key"),
        ("sentry_dsn_secret", "Sentry", "Sentry address with secret"),
        ("sentry_auth_token", "Sentry", "Sentry token"),
        ("grafana_token", "Grafana", "Grafana token"),
        ("anthropic_key", "Anthropic", "Anthropic API key"),
        ("openai_key", "OpenAI", "OpenAI API key"),
        ("huggingface_token", "Hugging Face", "Hugging Face token"),
        ("digitalocean_token", "DigitalOcean", "DigitalOcean token"),
        ("mapbox_token", "Mapbox", "Mapbox secret token"),
        ("firebase_key", "Firebase", "Firebase server key"),
        ("supabase_key", "Supabase", "Supabase secret key"),
        ("databricks_token", "Databricks", "Databricks token"),
        ("postman_key", "Postman", "Postman key"),
        ("linear_key", "Linear", "Linear key"),
        ("age_key", "age", "age private key"),
        ("private_key", "Private key", "Private key"),
        ("jwt", "JWT", "Signed token (JWT)"),
        ("basic_auth_url", "Web address", "Web address with password"),
        ("generic_password", "Password", "Password"),
        ("generic_api_key", "API key", "API key or secret"),
    )
}

# How a secret was hidden.
LAYERS: dict[str, str] = {
    "base64": "base64",
    "hex": "hexadecimal",
    "percent": "percent-encoding",
    "joined_string": "joined pieces of text",
    "kubernetes_secret": "Kubernetes secret",
    "docker_config": "Docker login file",
    "npmrc": "npm settings file",
    "basic_auth": "basic login header",
    "escaped": "escaped line breaks",
}

# What can be said about a secret without asking its provider.
FACTS: dict[str, str] = {
    "checksum": "Built-in checksum",
    "aws_account": "AWS account",
    "has_secret_half": "Secret half next to it",
    "gcp_project": "Google Cloud project",
    "stripe_mode": "Stripe mode",
    "jwt_expires": "Expires",
    "jwt_issuer": "Issued by",
    "key_encrypted": "Protected by a passphrase",
    "host": "Server",
    "host_scope": "Where the server is",
    "environment": "Environment",
}

# The features of the classifier in their fixed order, with the sentence for "this speaks for a real
# secret" and the one for "this speaks against it". A test keeps both true for every value.
REASONS: dict[str, tuple[str, str]] = {
    "random": ("Looks random, not like words", "Looks less random than a generated key"),
    "mixed": (
        "Letters, digits and capitals are mixed like in a generated key",
        "Letters, digits and capitals are not mixed like in a generated key",
    ),
    "words": ("Contains hardly any normal words", "Contains normal words"),
    "sequence": ("No run like 1234 or abcd in it", "Contains a run like 1234 or abcd"),
    "repeats": ("No repeated pattern in it", "Repeats the same characters"),
    "checksum": ("Its built-in checksum is right", "It has no valid built-in checksum"),
    "known_format": (
        "Has the form of a known kind of secret",
        "Does not have the form of a known kind of secret",
    ),
    "length": ("Long enough for a generated key", "Short for a generated key"),
    "placeholder": (
        "Not a placeholder or a published example",
        "It is a placeholder or a published example",
    ),
    "test_mode": ("Not marked as a key for tests", "It is a key for tests"),
    "public": ("Nothing says that it may be public", "This kind of key may be public"),
    "code": (
        "It is a fixed value, not a name in the code",
        "It is a name or a path in the code, not a fixed value",
    ),
    "reference": (
        "The value itself is here, not a pointer to a safe place",
        "It only points to a secret that is kept elsewhere",
    ),
    "encrypted": ("Nothing says that it is encrypted", "It is encrypted"),
    "hash": ("Nothing says that it is a hash", "It is marked as a hash or a commit"),
    "hash_length": (
        "Its name or its length says that it is not a hash",
        "It has the length of a hash or a commit, and no name that says secret",
    ),
    "identifier": (
        "Nothing says that it is only an identifier",
        "It is an identifier or a setting, not a secret",
    ),
    "file_data": (
        "It is not a picture, a file or a text in base64",
        "It is a picture, a file or a text in base64",
    ),
    "secret_name": (
        "Its name or the words before it say that it is a secret",
        "Neither its name nor the words before it say secret",
    ),
    "other_name": (
        "Its name does not say that it is something else",
        "Its name says that it is something else",
    ),
    "example_words": (
        "No word like example or dummy near it",
        "Words like example or dummy are near it",
    ),
    "revoked_words": (
        "Nothing near it says that it was revoked",
        "The text near it says that it was revoked",
    ),
    "admission": (
        "A note near it admits that it should not be here",
        "No note near it about a secret in the code",
    ),
    "production": ("Words like production or live are near it", "Nothing near it says production"),
    "test_path": ("The file is not a test", "The file is a test"),
    "example_path": (
        "The file is not an example or a template",
        "The file is an example or a template",
    ),
    "docs_path": ("The file is not documentation", "The file is documentation"),
    "generated_path": ("The file was not made by a tool", "The file was made by a tool"),
    "config_path": ("The file holds settings", "The file does not hold settings"),
    "hidden": ("It was encoded or split, which hides it", "It was not encoded or split"),
    "partner": (
        "A user name, an address or its second half is next to it",
        "No user name or address is next to it",
    ),
    "local_host": (
        "It is not for a server on the developer's computer",
        "It is for a server on the developer's computer",
    ),
}
FEATURES: tuple[str, ...] = tuple(REASONS)


# -- the classifier: written by scripts/train_classifier.py, do not edit by hand ---------------
# begin weights
INTERCEPT = -8.5674
WEIGHTS: dict[str, tuple[float, float, float]] = {  # mean and spread of the feature, its weight
    "random": (0.9460, 0.1940, 0.6435),
    "mixed": (0.7847, 0.3527, 0.8376),
    "words": (0.1557, 0.2955, -1.5396),
    "sequence": (0.0137, 0.1036, -0.4600),
    "repeats": (0.0508, 0.2109, -0.4539),
    "checksum": (-0.0074, 0.2126, 0.6446),
    "known_format": (0.3639, 0.4811, 0.9342),
    "length": (0.8777, 0.2098, 0.1634),
    "placeholder": (0.2007, 0.4005, -1.3053),
    "test_mode": (0.0849, 0.2787, -3.0570),
    "public": (0.0652, 0.2469, -2.2270),
    "code": (0.1857, 0.3889, -2.0939),
    "reference": (0.0263, 0.1601, -0.4526),
    "encrypted": (0.0538, 0.2256, -2.0163),
    "hash": (0.0751, 0.2635, -2.2910),
    "hash_length": (0.0387, 0.1928, -0.8275),
    "identifier": (0.1684, 0.3742, -3.0430),
    "file_data": (0.0370, 0.1887, -1.5553),
    "secret_name": (0.8290, 0.3765, 0.9037),
    "other_name": (0.0547, 0.2274, -0.9585),
    "example_words": (0.1014, 0.3018, -2.0490),
    "revoked_words": (0.0775, 0.2674, -3.1604),
    "admission": (0.0299, 0.1703, 0.1747),
    "production": (0.0028, 0.0525, 0.0860),
    "test_path": (0.0698, 0.2548, -0.8310),
    "example_path": (0.0359, 0.1861, -0.0592),
    "docs_path": (0.1445, 0.3516, -0.2609),
    "generated_path": (0.0368, 0.1883, -1.4086),
    "config_path": (0.5470, 0.4978, 0.0180),
    "hidden": (0.0211, 0.1436, 0.4384),
    "partner": (0.1444, 0.3514, 0.8052),
    "local_host": (0.1016, 0.3021, -1.8475),
}
# end weights


# -- results -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Reason:
    key: str
    weight: float  # contribution to the log-odds, positive when it speaks for a real secret


@dataclass(frozen=True)
class Finding:
    rule: str
    secret: str = field(repr=False)  # the raw value: never print, log or upload it
    identity: str = field(repr=False)  # what the fingerprint is made of: one per credential
    mask: str
    line: int  # 1-based position of the masked part in the original text
    column: int
    length: int
    layers: tuple[str, ...]  # how it was hidden, outside first; () means plain
    facts: dict[str, str]
    probability: float  # that this is a real secret and not an example or a look-alike
    verdict: str  # leak | review | ignored
    reasons: tuple[Reason, ...]  # the largest first, at most six
    regex_hit: bool  # a plain list of patterns reports it too
    entropy_hit: bool  # and so does that list with a limit on the entropy


def verdict_of(probability: float) -> str:
    return "leak" if probability >= LEAK else "review" if probability >= REVIEW else "ignored"


def mask_of(value: str) -> str:
    """Enough to recognise a key in the provider's console, never more than eight characters."""
    shown = "".join(c if c.isprintable() and not c.isspace() else "?" for c in value.strip())
    return f"{shown[:4]}••••{shown[-4:]}" if len(shown) >= 20 else f"{shown[:2]}••••"


def fingerprint(identity: str, key: bytes) -> str:
    """Same credential, same fingerprint. The key keeps others from testing guesses against it."""
    return hmac.new(key, identity.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:32]


def redact(text: str, findings: Iterable[Finding]) -> str:
    """The text with a mask in the place of every finding, and of every copy of its value. The number
    of lines stays the same, so positions are still right."""
    known = list(findings)
    starts = _line_starts(text)
    spans = []
    for finding in known:
        if finding.line <= len(starts):
            start = starts[finding.line - 1] + finding.column - 1
            spans.append((start, start + finding.length, finding.mask))
    out, at = [], 0
    for start, end, mask in sorted(spans):
        if end <= at:
            continue
        if start >= at:
            out.append(text[at:start])
            out.append(mask)
        out.append("\n••••" * text.count("\n", max(start, at), end))
        at = end
    out.append(text[at:])
    result = "".join(out)
    for finding in known:
        if len(finding.secret) >= 8:
            result = result.replace(finding.secret, finding.mask)
    return result


# -- patterns ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Pattern:
    """One entry of the plain list. Its first group is the secret.

    Searching for a fixed word is far faster than running an expression, so a pattern runs only
    around its keywords. Every match contains one of them, at most `before` characters in."""

    rule: str
    regex: re.Pattern[str]
    keywords: tuple[str, ...]
    before: int
    size: int


# A key starts at the beginning of a word, or after a written line break such as \n in JSON.
_LEFT = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"
_W, _D = "A-Za-z0-9", "A-Za-z0-9_-"  # what may not follow a key: a letter or digit, or also a dash


def _key(
    rule: str, keywords: str, before: int, size: int, tail: str, body: str, left: str = _LEFT
) -> _Pattern:
    regex = re.compile(f"{left}({body})(?![{tail}])", re.ASCII)
    return _Pattern(rule, regex, tuple(keywords.split()), before, size + 2)


# fmt: off
_PATTERNS: tuple[_Pattern, ...] = (
    _key("aws_access_key", "AKIA ASIA", 0, 20, _W, r"(?:AKIA|ASIA)[A-Z2-7]{16}"),
    _key("google_api_key", "AIza", 0, 39, _D, r"AIza[\w-]{35}"),
    _key("google_oauth_secret", "GOCSPX-", 0, 35, _D, r"GOCSPX-[\w-]{28}"),
    _key("azure_storage_key", "AccountKey=", 0, 99, "=", r"[A-Za-z0-9+/]{86}==", "AccountKey="),
    _key("azure_storage_key", "+ASt", 76, 88, "=", r"[A-Za-z0-9+/]{76}\+ASt[A-Za-z0-9+/]{6}=="),
    _key("azure_client_secret", "Q~", 4, 40, ".~" + _D, r"[\w~.]{3}[0-9]Q~[\w~.-]{31,34}"),
    _key("github_pat", "ghp_ gho_ ghu_ ghs_", 0, 40, _W, r"gh[opsu]_[A-Za-z0-9]{36}"),
    _key("github_pat", "ghr_", 0, 80, _W, r"ghr_[A-Za-z0-9]{36,76}"),
    _key("github_pat", "github_pat_", 0, 93, _W, r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"),
    _key("gitlab_pat", "glpat- gldt- glrt- glptt-", 0, 90, _D,
         r"gl(?:pat|dt|rt|ptt)-[\w-]{20,64}(?:\.[0-9a-z]{2}\.?[0-9a-z]{7,12})?"),
    _key("npm_token", "npm_", 0, 40, _W, r"npm_[A-Za-z0-9]{36}"),
    _key("pypi_token", "pypi-AgE", 0, 510, _D, r"pypi-AgE[\w-]{50,500}"),
    _key("dockerhub_pat", "dckr_pat_ dckr_oat_", 0, 41, _D, r"dckr_[op]at_[\w-]{27,32}"),
    _key("cloudflare_token", "cfut_ cfat_ cfk_", 0, 66, _W, r"cf(?:ut|at|k)_[A-Za-z0-9]{40,60}"),
    _key("terraform_token", ".atlasv1.", 14, 93, _D, r"[A-Za-z0-9]{14}\.atlasv1\.[\w-]{60,70}"),
    _key("vault_token", "hvs. hvb.", 0, 204, _D, r"hv[sb]\.[\w-]{24,200}"),
    _key("stripe_live_key", "k_live_", 1, 256, _W, r"[rs]k_live_[A-Za-z0-9]{24,247}"),
    _key("stripe_test_key", "k_test_", 1, 256, _W, r"[rs]k_test_[A-Za-z0-9]{24,247}"),
    _key("stripe_webhook_secret", "whsec_", 0, 72, "+/=" + _W, r"whsec_[A-Za-z0-9+/]{32,64}={0,2}"),
    _key("slack_bot_token", "xox", 0, 112, _D, r"xox[abeprs]-(?:[0-9]{1,13}-){1,3}[A-Za-z0-9]{24,64}"),
    _key("slack_app_token", "xapp-", 0, 100, _D, r"xapp-[0-9]-[A-Z0-9]{9,12}-[0-9]{10,13}-[0-9a-f]{64}"),
    _key("slack_webhook", "https://hooks.slack.com/", 0, 120, _W,
         r"https://hooks\.slack\.com/(?:services|workflows|triggers)(?:/[A-Za-z0-9]{8,14}){2}/[A-Za-z0-9]{20,48}"),
    _key("telegram_bot_token", ":AA", 10, 46, _D, r"[0-9]{8,10}:AA[\w-]{33}"),
    _key("sendgrid_key", "SG.", 0, 69, _D, r"SG\.[\w-]{22}\.[\w-]{43}"),
    _key("mailgun_key", "key-", 0, 36, _W, r"key-[0-9a-f]{32}"),
    _key("sentry_auth_token", "sntrys_", 0, 410, _D, r"sntrys_[\w+/=-]{60,400}"),
    _key("sentry_auth_token", "sntryu_", 0, 71, _D, r"sntryu_[0-9a-f]{64}"),
    _key("grafana_token", "glsa_", 0, 46, _D, r"glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}"),
    _key("anthropic_key", "sk-ant-", 0, 110, _D, r"sk-ant-(?:api|admin)[0-9]{2}-[\w-]{93}AA"),
    _key("openai_key", "T3BlbkFJ", 101, 206, _D,
         r"sk-(?:proj-|svcacct-|admin-)?[\w-]{20,90}T3BlbkFJ[\w-]{20,90}"),
    _key("huggingface_token", "hf_", 0, 37, _W, r"hf_[A-Za-z0-9]{34}"),
    _key("digitalocean_token", "dop_v1_ doo_v1_ dor_v1_", 0, 71, _D, r"do[opr]_v1_[0-9a-f]{64}"),
    _key("mapbox_token", "sk.eyJ", 0, 350, _D, r"sk\.eyJ[\w-]{50,300}\.[\w-]{20,40}"),
    _key("firebase_key", ":APA91b", 11, 160, _D, r"AAAA[\w-]{7}:APA91b[\w-]{134,140}"),
    _key("supabase_key", "sbp_", 0, 44, _D, r"sbp_[0-9a-f]{40}"),
    _key("supabase_key", "sb_secret_", 0, 41, _D, r"sb_secret_[\w-]{31}"),
    _key("databricks_token", "dapi", 0, 38, _W, r"dapi[0-9a-f]{32}(?:-[0-9])?"),
    _key("postman_key", "PMAK-", 0, 64, _W, r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}"),
    _key("linear_key", "lin_api_", 0, 48, _W, r"lin_api_[A-Za-z0-9]{40}"),
    _key("age_key", "AGE-SECRET-KEY-1", 0, 74, _W, r"AGE-SECRET-KEY-1[0-9A-Z]{58}"),
    _key("jwt", "eyJ", 0, 9420, _D, r"eyJ[\w-]{8,2000}\.eyJ[\w-]{8,6000}\.[\w-]{16,1400}"),
)
# fmt: on

# Words in front of a value that say it is a secret, and what may stand between the two.
_STEMS = ("passw", "passphrase", "pwd", "secret", "token", "key", "credential")
_PASSWORD_WORDS = ("pass", "pwd", "login")
_SEARCHED = (
    *_PASSWORD_WORDS,
    "secret",
    "token",
    "key",
    "credential",
    "auth",
)  # how the stems begin
_ENDS = frozenset("\n\r)};&+*/%#!~^@$")  # behind a name: no value follows here
_STEM = "(?:" + "|".join(_STEMS) + r"|(?:pass|auth)(?!\w))"
_EQUALS = r"(?:={1,3}|:=|=>|:|,|\|\||\?\?|\?=|>)"

# The generic entries of the plain list. Open-source scanners use the same two ideas.
_PLAIN_KEY = re.compile(
    r"(?:key|token|secret|credential)[\w.-]{0,40}[\"'`\]]{0,2}[ \t]{0,30}"
    + _EQUALS
    + r"[ \t]{0,30}"
    r"[\"'`]?([\w+/=.~-]{16,200})(?=[\"'`\s;,)\\]|$)",
    re.IGNORECASE | re.ASCII,
)
_PLAIN_PASSWORD = re.compile(
    r"(?:passw|passphrase|pwd)[\w.-]{0,40}[\"'`\]]{0,2}[ \t]{0,30}" + _EQUALS + r"[ \t]{0,30}"
    r"(?:[\"'`]([^\s\"'`]{6,200})[\"'`]|([^\s\"'`,;()\[\]{}<>$]{6,200})(?=[\s;,)]|$))",
    re.IGNORECASE | re.ASCII,
)
_PLAIN_BEARER = re.compile(
    r"bearer[ \t]{1,4}([\w+/=.~-]{20,500})(?![\w+/=.~-])", re.IGNORECASE | re.ASCII
)
_PLAIN_CURL = re.compile(r"(?:-u|--user)[ =][\"']?[\w.@-]{1,60}:([^\s\"'`]{6,200})", re.ASCII)
_PLAIN_URL = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z][A-Za-z0-9]{1,20}(?:\+[A-Za-z0-9]{1,20})?)://"
    r"([^\s:/@\"'`<>\\]{0,100}):([^\s/\"'`\\]{1,200})@([A-Za-z0-9._\[\]%{}$-]{1,253})",
    re.ASCII,
)

# What Kashif reads on top of that: types, calls, escaped quotes, and name and value on two lines.
_QUOTED = re.compile(
    _STEM + r"[\w.-]{0,40}[\"'`\]\\]{0,4}[ \t]{0,30}"
    r"(?:\??:[ \t]{0,4}[A-Za-z_][\w.<>\[\]|? ]{0,40}?(?=[ \t]{0,4}=)|[*\w.]{1,20}(?=[ \t]{1,4}=))?"
    r"[ \t]{0,30}(?:" + _EQUALS + r"|[(|])[ \t]{0,30}(?:[\w.]{1,40}\([ \t]{0,3})?"
    r"(?:\w{1,20}[:=][ \t]{0,3})?(\\{0,2}(?:\"\"\"|'''|[\"'`]))((?:(?!\1)[^\r\n]){4,400}?)\1",
    re.IGNORECASE | re.ASCII,
)
_BARE = re.compile(
    _STEM + r"[\w.-]{0,40}[\"'`\]\\]{0,4}[ \t]{0,30}(?:={1,3}|:=|=>|:|\?=)[ \t]{0,30}"
    r"([^\s\"'`,;<>(){}\[\]]{6,400})(?=[\s,;<\\\"'`]|$)",
    re.IGNORECASE | re.ASCII,
)
# Nearly all words like "key" in code are followed by something else than a value. One quick look at
# what follows saves the slower expressions from running there.
_GATE = re.compile(
    _STEM + r"[\w.-]{0,40}[\"'`\]\\]{0,4}(?:[ \t]{0,30}(?:[=:|?>]|[(,][ \t]{0,30}"
    r"(?:[\"'`\\]|\w[\w.]{0,40}[(:=]|[\w+/=.~-]{16}))|[ \t]{1,4}[*\w.]{1,20}[ \t]{1,4}=|[ \t]{0,4}\{"
    r"|[ \t]{0,4},?[ \t]{0,4}(?:\r?\n)?[ \t]{0,60}[\"']?value)",
    re.IGNORECASE | re.ASCII,
)
_PAIR = re.compile(
    _STEM + r"[\w.-]{0,40}[\"']?[ \t]{0,4},?[ \t]{0,4}(?:\r?\n)?[ \t]{0,60}[\"']?value[\"']?"
    r"[ \t]{0,10}[:=][ \t]{0,10}(?:[\"']([^\"'\r\n]{4,400})[\"']|([^\s\"'#]{6,400}))",
    re.IGNORECASE | re.ASCII,
)
_BLOCK = re.compile(_STEM + r"[\w.-]{0,40}\"[ \t]{0,4}\{", re.IGNORECASE | re.ASCII)
_BLOCK_DEFAULT = re.compile(r"default[ \t]{0,20}=[ \t]{0,4}\"([^\"\n]{4,400})\"")
_OPTION = re.compile(r"(?:^|[\s\"'])--?[\w-]{0,40}$")
_FLAG = re.compile(
    _STEM + r"[\w-]{0,30}[ \t]{1,4}[\"']?([^\s\"'`$]{6,400})", re.IGNORECASE | re.ASCII
)

# A secret in a sentence: "the login of the printer is now ...", "here is the key that we use:".
_SPOKEN = re.compile(
    r"(?:login|pass(?:word|phrase|wd)?s?|pwd|keys?|tokens?|secrets?|credentials?)"
    r"(?:(?:[ \t]{1,3}[a-z]{1,12}){0,8}(?:[ \t]{0,3}[:=]|[ \t]is|[ \t]now)(?:[ \t]{0,3}\r?\n){0,2}[ \t>]{0,8}"
    r"|[ \t]{1,3})([\"'`]?)([^\s\"'`<>(){}\[\],;]{8,64})\1(?=[\s.,;:!?)]|$)",
    re.IGNORECASE | re.ASCII,
)
_BEARER = re.compile(
    r"bearer[ \t]{1,4}([^\s\"'`<>(){}\[\],;$]{12,500})(?=[\s\"'`,;)]|$)", re.IGNORECASE | re.ASCII
)
# The words right before a string that has no name: "the new key is", "token of the hub:".
_SAYS_SECRET = re.compile(
    r"(?:passw|passphrase|pwd|secret|token|credential|login|(?<![a-z])key)\w{0,12}"
    r"(?:[^\w\n.;!?]{1,4}\w{1,20}){0,5}[^\w\n.;!?]{0,6}$"
)

# And a random string in a text that speaks about a key.
_LOOSE_VALUE = re.compile(
    r"(?=[A-Za-z+/_-]{0,127}[0-9])([A-Za-z0-9_-]{20,128}|[A-Za-z0-9+/]{20,128}={0,2})[.:]?"
)
_LOOSE_WORDS = re.compile(
    r"passw|passphrase|pwd|secret|token|key|credential|auth|vault|hard-?coded|temporar(?:y|ily)|for now",
    re.IGNORECASE,
)

_PEM_BEGIN = re.compile(r"-----BEGIN ((?:[A-Z0-9]{2,10} ){0,3})PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}KEY(?: BLOCK)?-----")
_AWS_HALF = re.compile(r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
_HEX = re.compile(r"[0-9a-f]+|[0-9A-F]+")
_DIGIT = re.compile(r"[0-9]")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)

# The fixed beginning of a key says nothing about how random the rest is.
_PREFIX = re.compile(
    r"AKIA|ASIA|AIza(?:Sy)?|GOCSPX-|gh[oprsu]_|github_pat_|gl(?:pat|dt|rt|ptt)-|npm_|"
    r"pypi-AgEIcHlwaS5vcmc|pypi-AgE|dckr_[op]at_|cf(?:ut|at|k)_|hv[sb]\.|[prs]k_(?:live|test)_|whsec_|"
    r"xox[abeprs]-[0-9-]*|xapp-[0-9]-[A-Z0-9]+-[0-9]+-|[0-9]{8,10}:AA|SG\.|key-|sntry[su]_|glsa_|"
    r"sk-ant-(?:api|admin)[0-9]{2}-|sk-(?:proj-|svcacct-|admin-)?|hf_|do[opr]_v1_|sbp_|sb_secret_|"
    r"dapi|PMAK-|lin_api_|AGE-SECRET-KEY-1|[A-Za-z0-9]{14}\.atlasv1\.|AAAA[\w-]{7}:APA91b"
)


# -- what a key says about itself --------------------------------------------------------------

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_DATABASES = frozenset(
    "postgres postgresql mysql mariadb mongodb redis rediss amqp amqps mssql sqlserver clickhouse "
    "cockroachdb timescaledb".split()
)
_LOCAL_HOSTS = frozenset(
    "localhost 0.0.0.0 ::1 host.docker.internal db database postgres postgresql mysql mariadb "
    "redis mongo mongodb rabbitmq cache".split()
)
_PRIVATE_NET = re.compile(r"10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.")
_INTERNAL = (".internal", ".local", ".lan", ".corp", ".intranet", ".svc")
_ENVIRONMENTS = (
    ("staging", re.compile(r"(?<![a-z])(?:staging|stage|stg|uat|pre-?prod)(?![a-z])")),
    ("production", re.compile(r"(?<![a-z])(?:production|prod|prd|live)(?![a-z])")),
    ("test", re.compile(r"(?<![a-z])(?:test|testing|dev|development|sandbox|qa|local)(?![a-z])")),
)
_GCP_KEY_ID = re.compile(r"private_key_id\\{0,2}\"\s{0,20}:\s{0,20}\\{0,2}\"([0-9a-f]{16,64})")
_GCP_PROJECT = re.compile(r"project_id\\{0,2}\"\s{0,20}:\s{0,20}\\{0,2}\"([a-z0-9.:-]{4,80})")


def checksum62(body: str) -> str:
    """CRC-32 in base 62, six characters: the end of GitHub and npm tokens."""
    number, digits = zlib.crc32(body.encode()), ""
    while number:
        number, rest = divmod(number, 62)
        digits = _BASE62[rest] + digits
    return digits.rjust(6, "0")


def _checksum(rule: str, value: str) -> str:
    if rule == "npm_token" or (rule == "github_pat" and value[2] in "opsu" and len(value) == 40):
        body = value[4:]
        return "valid" if checksum62(body[:30]) == body[30:] else "invalid"
    return ""


def aws_account(key_id: str) -> str:
    """Key ids contain the number of their account. Ids from before 2019 do not: their fifth letter is
    below Q."""
    try:
        number = int.from_bytes(base64.b32decode(key_id[4:20])[:6], "big")
    except (binascii.Error, ValueError):
        return ""
    account = (number & 0x7FFFFFFFFF80) >> 7
    return f"{account:012d}" if number >> 47 and account < 10**12 else ""


def _jwt_part(part: str) -> dict[str, Any]:
    try:
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _jwt_facts(claims: dict[str, Any]) -> dict[str, str]:
    facts = {}
    expires = claims.get("exp")
    if expires is None:
        facts["jwt_expires"] = "never"
    elif isinstance(expires, (int, float)):
        try:
            moment = datetime.fromtimestamp(expires, timezone.utc)
            facts["jwt_expires"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError):
            pass
    if isinstance(claims.get("iss"), str):
        facts["jwt_issuer"] = claims["iss"][:100]
    return facts


def _host_scope(host: str) -> str:
    name = host.strip("[]").lower()
    if name in _LOCAL_HOSTS or name.startswith("127."):
        return "local"
    inside = "." not in name or name.endswith(_INTERNAL) or ".svc." in name
    return "internal" if inside or _PRIVATE_NET.match(name) else "external"


def _environment(*names: str) -> str:
    """The first name that says where it belongs decides: variable, server, then the file."""
    for name in names:
        low = name.lower()
        for environment, words in _ENVIRONMENTS:
            if words.search(low):
                return environment
    return ""


def _pem_body(text: str) -> str:
    """The key itself, the same whether it was written on many lines, on one, or in pieces."""
    begin = _PEM_BEGIN.search(text)
    end = _PEM_END.search(text, begin.end()) if begin else None
    body = text[begin.end() if begin else 0 : end.start() if end else len(text)]
    body = re.sub(r"\\{1,4}[nrt]", "\n", body)
    body = re.sub(r"[\"'`]\s{0,20}\+?\s{0,20}[\"'`]", "\n", body)
    body = "".join(line for line in body.splitlines() if ":" not in line)
    return re.sub(r"[^A-Za-z0-9+/=]", "", body)


def _pem_encrypted(text: str, body: str) -> bool:
    if "ENCRYPTED" in text:
        return True
    try:
        data = base64.b64decode(body[:80])
    except (binascii.Error, ValueError):
        return False
    return data.startswith(b"openssh-key-v1\x00") and data[19:23] != b"none"


def _url_identity(match: re.Match[str]) -> str:
    """User, password and server: options, database names and drivers do not make another secret."""
    scheme = match.group(1).lower().split("+")[0].replace("postgresql", "postgres")
    user, password = (urllib.parse.unquote(match.group(i)) for i in (2, 3))
    return f"{scheme}://{user}:{password}@{match.group(4).lower()}"


def identity_of(rule: str, value: str) -> str:
    """What stays the same wherever a credential is written down: its fingerprint is made of this."""
    if rule in ("database_url", "basic_auth_url", "sentry_dsn_secret"):
        match = _PLAIN_URL.search(value)
        return _url_identity(match) if match else value
    if rule == "gcp_service_account":
        key_id = _GCP_KEY_ID.search(value)
        return key_id.group(1) if key_id else _pem_body(value)
    return _pem_body(value) if rule == "private_key" else value


# -- reading a text ----------------------------------------------------------------------------


@dataclass
class _Hit:
    """A string that may be a secret, with what stands around it."""

    rule: str
    value: str
    identity: str
    core: str  # the part that has to be random
    start: int
    end: int
    rank: int  # 3 exact format, 2 address with password, 1 known by its name, 0 only a name
    plain: bool = False  # the plain list of patterns reports it
    dense: bool = False  # and its entropy is above the limit
    layers: tuple[str, ...] = ()
    facts: dict[str, str] = field(default_factory=dict)
    anchor: int = -1  # where the whole expression starts, when that is before the secret
    shown: str = ""  # what the mask is made of, when that is not the whole value
    name: str = ""
    line: str = ""  # its line without the value, in small letters
    near: str = ""  # the same with the lines around it and the blocks it is in
    about: str = ""  # the same without its neighbours, which may be about another key
    quoted: bool = True
    comment: bool = False
    said: bool = False  # it has no name, but the words before it speak of a secret
    row: int = 0  # 1-based place of the secret in its text
    column: int = 0


class _Budget:
    """Decoded text is read again. This limits how much, so that nested data cannot grow forever."""

    def __init__(self) -> None:
        self.characters = 2 * MAX_FILE
        self.pieces = 4_000

    def take(self, size: int) -> bool:
        self.characters -= size
        self.pieces -= 1
        return self.characters >= 0 and self.pieces >= 0


_LIMIT_KEY, _LIMIT_NAME = 3.0, 3.5  # entropy limits of the comparison, in bits per character
_WORD_LENGTH = 20
_WORD_NEEDLE = b"a" * _WORD_LENGTH


def _table(more: str) -> bytes:
    """Letters, digits and some signs become "a", everything else a space."""
    return bytes(97 if i < 128 and (chr(i).isalnum() or chr(i) in more) else 32 for i in range(256))


_WORD_TABLE, _BASE64_TABLE = _table("+/=_.~:-"), _table("+/")


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    size = len(value)
    return -sum(n / size * math.log2(n / size) for n in Counter(value).values()) if size else 0.0


def _line_starts(text: str) -> list[int]:
    ends = accumulate(len(line) + 1 for line in text.split("\n"))
    return [0, *ends][:-1]


def _positions(text: str, word: str) -> Iterator[int]:
    """Where a word stands. A word without a space is found twice as fast, spaces are everywhere."""
    at = text.find(word)
    while at >= 0:
        yield at
        at = text.find(word, at + len(word))


def _matches(
    text: str, expression: re.Pattern[str], words: Iterable[str]
) -> Iterator[re.Match[str]]:
    """Matches that begin with one of the words."""
    for word in words:
        for at in _positions(text, word):
            match = expression.match(text, at)
            if match:
                yield match


def _long_words(text: str, table: bytes = _WORD_TABLE) -> list[tuple[int, int]]:
    """Runs of at least 20 characters that can be part of a key.

    Code has few of them, so everything else only has to look at a small part of the text. Every
    character is mapped to "a" or a space, because finding twenty times "a" is very fast."""
    data = text.encode("ascii", "replace").translate(table)
    out = []
    start = data.find(_WORD_NEEDLE)
    while start >= 0:
        end = data.find(b" ", start + _WORD_LENGTH)
        end = len(data) if end < 0 else end
        out.append((start, end))
        start = data.find(_WORD_NEEDLE, end)
    return out


class _Words:
    """The long words of a text, one per line, with the way back to their place in the text."""

    def __init__(self, text: str) -> None:
        self.spans = _long_words(text)
        self.list = [text[a:b] for a, b in self.spans]
        self.text = "\n".join(self.list)
        self.offsets: list[int] = []

    def place(self, at: int) -> int:
        if not self.offsets:
            lengths = accumulate(end - start + 1 for start, end in self.spans)
            self.offsets = [0, *lengths][:-1]
        index = bisect.bisect_right(self.offsets, at) - 1
        return self.spans[index][0] + at - self.offsets[index]


def _make(rule: str, value: str, start: int, rank: int, *, plain: bool = True) -> _Hit:
    """A key with a format of its own: split off its fixed part and read what it says."""
    end, core, shown, near = start + len(value), value, "", ""
    facts: dict[str, str] = {}
    if rule == "slack_webhook":
        core = shown = value.rpartition("/")[2]
        start = end - len(core)
    elif rule == "jwt":
        _, claims, core = value.split(".")
        data = _jwt_part(claims)
        facts = _jwt_facts(data)
        near = json.dumps(data)[:400].lower()
    elif rank == 3:
        core = _PREFIX.sub("", value, count=1) or value
    if rule == "aws_access_key":
        account = aws_account(value)
        facts = {"aws_account": account} if account else {}
    elif rule in ("stripe_live_key", "stripe_test_key"):
        facts = {"stripe_mode": rule[7:11]}
    checksum = _checksum(rule, value)
    if checksum:
        facts["checksum"] = checksum
    limit = _LIMIT_KEY if rank >= 2 else _LIMIT_NAME
    dense = plain and entropy(value) >= limit
    anchor = end - len(value)
    return _Hit(
        rule,
        value,
        value,
        core,
        start,
        end,
        rank,
        plain,
        dense,
        facts=facts,
        near=near,
        anchor=anchor,
        shown=shown,
    )


def _find_keys(text: str, words: _Words, hits: list[_Hit]) -> None:
    for pattern in _PATTERNS:
        for word in pattern.keywords:
            if word not in words.text:
                continue
            for found in _positions(words.text, word):
                at = words.place(found)
                for begin in range(max(0, at - pattern.before), at + 1):
                    match = pattern.regex.match(text, begin, at + pattern.size)
                    if match and match.end() > at:
                        hits.append(_make(pattern.rule, match.group(1), match.start(1), 3))
                        break
                if len(hits) > MAX_HITS:
                    return


def _find_urls(text: str, hits: list[_Hit]) -> None:
    for at in _positions(text, "://"):
        begin = at
        while begin > max(0, at - 42) and (text[begin - 1].isalnum() or text[begin - 1] == "+"):
            begin -= 1
        match = None
        while match is None and 0 <= begin < at:
            match = _PLAIN_URL.match(text, begin)
            begin = text.find("+", begin, at) + 1 or at
        if match is None or match.end(1) != at:
            continue
        scheme, user, password, host = match.groups()
        family = scheme.lower().split("+")[0]
        rule = "database_url" if family in _DATABASES else "basic_auth_url"
        if _HEX.fullmatch(user) and _HEX.fullmatch(password) and len(user) == len(password) == 32:
            rule = "sentry_dsn_secret"
        tail = re.compile(r"[^\s\"'`<>\\]{0,300}").match(text, match.end())
        value = match.group() + (tail.group() if tail else "")
        secret = urllib.parse.unquote(password)
        hits.append(
            _Hit(
                rule,
                value,
                _url_identity(match),
                secret,
                match.start(3),
                match.end(3),
                2,
                plain=True,
                dense=entropy(secret) >= _LIMIT_KEY,
                facts={"host": host[:100], "host_scope": _host_scope(host)},
                anchor=match.start(),
                shown=password,
            )
        )
        if len(hits) > MAX_HITS:
            return


def _find_private_keys(text: str, hits: list[_Hit]) -> None:
    for at in _positions(text, "-----BEGIN"):
        begin = _PEM_BEGIN.match(text, at)
        if begin is None:
            continue
        following = text.find("-----BEGIN", at + 10)
        limit = min(at + 16_000, following if following >= 0 else len(text))
        end = _PEM_END.search(text, begin.end(), limit)
        if end is None:
            continue
        value = text[at : end.end()]
        body = _pem_body(value)
        facts = {"key_encrypted": "yes" if _pem_encrypted(value, body) else "no"}
        rule, identity = "private_key", body
        around = text[max(0, at - 3_000) : end.end() + 3_000]
        if "service_account" in around and "private_key" in around:
            rule = "gcp_service_account"
            key_id, project = _GCP_KEY_ID.search(around), _GCP_PROJECT.search(around)
            identity = key_id.group(1) if key_id else body
            if project:
                facts["gcp_project"] = project.group(1)
        plain = end.start() - begin.end() >= 64
        layers = ("escaped",) if "\\n" in value else ()
        hits.append(
            _Hit(
                rule,
                value,
                identity,
                body[40:440],  # it starts with the name of the algorithm, which is not secret
                at,
                end.end(),
                3,
                plain,
                plain,
                layers,
                facts,
                shown=body,
            )
        )
        if len(hits) > MAX_HITS:
            return


def _generic(password: bool, value: str, start: int, plain: bool) -> _Hit:
    rule = "generic_password" if password else "generic_api_key"
    dense = plain and entropy(value) >= _LIMIT_NAME
    return _Hit(rule, value, value, value, start, start + len(value), 0, plain, dense)


def _read_assignment(text: str, at: int) -> tuple[int, int] | None:
    """The value that belongs to the name at this position, also when a plain pattern misses it."""
    match = _QUOTED.match(text, at)
    if match:
        return match.span(2)
    match = _BARE.match(text, at)
    if match:
        return match.span(1)
    match = _PAIR.match(text, at)
    if match:
        return match.span(match.lastindex or 0)
    match = _BLOCK.match(text, at)
    if match:
        stop = text.find("\n}", match.end(), match.end() + 400)
        match = _BLOCK_DEFAULT.search(text, match.end(), stop if stop >= 0 else match.end() + 400)
        return match.span(1) if match else None
    return None


def _read_flag(text: str, at: int) -> tuple[int, int] | None:
    """The value after an option: --password VALUE."""
    if text.find("-", max(0, at - 44), at) < 0 or not _OPTION.search(text[max(0, at - 44) : at]):
        return None
    match = _FLAG.match(text, at)
    return match.span(1) if match else None


def _read_sentence(text: str, at: int, password: bool) -> tuple[int, int] | None:
    """The value in "the login of the printer is now ...", when it looks like a generated one."""
    match = _SPOKEN.match(text, at)
    if match is None:
        return None
    value = match.group(2) if match.group(1) else match.group(2).rstrip(".:!?")
    mixed = any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
    if mixed and _worth_a_look(value, True) and (password or _looks_random(value, 14)):
        return match.start(2), match.start(2) + len(value)
    return None


def _find_assignments(text: str, hits: list[_Hit]) -> None:
    lower = text.lower()
    if len(lower) != len(text):  # a few letters grow when they are made small
        lower = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    known: dict[int, _Hit] = {}  # by the start of the value: "secret_token" contains two stems

    def add(password: bool, span: tuple[int, int], plain: bool, name: str = "") -> None:
        if len(hits) > MAX_HITS:
            return
        hit = _generic(password, text[span[0] : span[1]], span[0], plain)
        hit.name = name
        same = known.setdefault(span[0], hit)
        if same is hit:
            hits.append(hit)
        else:
            same.plain, same.dense = same.plain or hit.plain, same.dense or hit.dense

    for stem in _SEARCHED:
        password = stem in _PASSWORD_WORDS
        expression = _PLAIN_PASSWORD if password else _PLAIN_KEY
        for at in _positions(lower, stem):
            if lower[at + len(stem) : at + len(stem) + 1] in _ENDS:
                continue
            gate = _GATE.match(text, at)
            match = expression.match(text, at) if gate else None
            plain = match.span(match.lastindex or 0) if match else None
            found = (_read_assignment(text, at) if gate else None) or _read_flag(text, at)
            if found is None and plain is None:
                found = _read_sentence(text, at, password)
                if found:
                    add(password, found, False)
            elif plain and (found is None or plain[1] <= found[0] or found[1] <= plain[0]):
                add(password, plain, True)
            elif found and (plain or _worth_a_look(text[found[0] : found[1]], password)):
                add(password, found, plain is not None)
            if len(hits) > MAX_HITS:
                return
    for at in _positions(lower, "bearer"):
        match = _PLAIN_BEARER.match(text, at)
        more = None if match else _BEARER.match(text, at)
        if match:
            add(False, match.span(1), True)
        elif more and any(c.isdigit() for c in more.group(1)):
            add(False, more.span(1), False)
    for at in _positions(lower, "curl"):
        match = _PLAIN_CURL.search(text, at, at + 500)
        if match:
            add(True, match.span(1), True, "password")


def _looks_random(value: str, least: int) -> bool:
    if len(value) < least or value.isdigit() or _UUID.fullmatch(value):
        return False
    return _randomness(value) >= 0.8 and _word_share(value) < 0.4


def _find_loose(text: str, words: _Words, hits: list[_Hit]) -> None:
    """A random string in a sentence or a call about a key: "the old token ... still works"."""
    for (start, _), word in zip(words.spans, words.list):  # noqa: B905
        match = _LOOSE_VALUE.fullmatch(word)
        if match is None:
            continue
        value = match.group(1)
        end = start + len(value)
        before = text[max(0, start - 160) : start].split("\n")[-3:]
        after = text[end : end + 60].split("\n", 1)[0]
        if not _LOOSE_WORDS.search("\n".join((*before, after))):
            continue
        if _looks_random(value, 20):
            hits.append(_generic(False, value, start, False))
        if len(hits) > MAX_HITS:
            return


def _worth_a_look(value: str, password: bool) -> bool:
    """Only for values that the plain list does not report: drop sentences and ordinary names."""
    if any(c.isspace() for c in value) or value.startswith(("http://", "https://")):
        return False
    return len(value) >= (6 if password else 12) and (password or any(c.isdigit() for c in value))


# -- hidden secrets ----------------------------------------------------------------------------

# Every fourth letter of text in base64 is one of these, and the first half of every byte of text in
# hexadecimal is 2 to 7. That rules out nearly all other strings before anything is decoded.
_ENCODED_TEXT = re.compile(
    r"((?:[I-Za-f][A-Za-z0-9+/]{3}){4}[A-Za-z0-9+/]{4,}={0,2})"
    r"|(?:[2-7][0-9a-fA-F]|0[aAdD9]){16,}(?![A-Za-z0-9+/])"
)
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_TEXT_BYTES = bytes([9, 10, 13, *range(32, 127)])
_PIECE = r"(?:\"(?:[^\"\\\n]|\\.){0,2000}\"|'(?:[^'\\\n]|\\.){0,2000}'|`(?:[^`\\\n]|\\.){0,2000}`)"
_JOINED = re.compile(_PIECE + r"(?:\s{0,200}\+\s{0,200}[bfru]?" + _PIECE + ")+")
_K8S_KIND = re.compile(r"kind: [\"']?Secret[\"']?[ \t]*\r?$", re.MULTILINE)
_K8S_DATA = re.compile(r"^([ \t]*)data:[ \t]*\r?$", re.MULTILINE)
_K8S_ENTRY = re.compile(
    r"([ \t]*)([\w.-]{1,80}):[ \t]*[\"']?([A-Za-z0-9+/]{4,}={0,2})[\"']?[ \t]*\r?"
)
_LOGIN = re.compile(
    r"(?:(?<=\")(auth)\"\s{0,8}:\s{0,8}\"|((?<=_)auth|_password)[ \t]{0,8}=[ \t]{0,8}\"?|asic[ \t]{1,4})"
    r"([A-Za-z0-9+/]{8,2000}={0,2})"
)
_PLAIN_SETTINGS = frozenset("username user host hostname port database dbname region name".split())


def _decode_base64(value: str) -> str:
    """The text in a base64 string, or "" when it is not text."""
    body = value.rstrip("=")
    if len(body) % 4 == 1:
        return ""
    try:
        data = binascii.a2b_base64(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return ""
    return _readable(data)


def _decode_hex(value: str) -> str:
    return _readable(bytes.fromhex(value))


def _readable(data: bytes) -> str:
    odd = data.translate(None, _TEXT_BYTES)
    if odd and (min(odd) < 128 or len(odd) * 2 > len(data)):
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _look_inside(
    decoded: str,
    name: str,
    layers: tuple[str, ...],
    span: tuple[int, int],
    depth: int,
    budget: _Budget,
) -> list[_Hit]:
    """Scan decoded text. What is found there has the position of the string that hid it."""
    if not decoded or not budget.take(len(decoded)):
        return []
    alone = len(decoded) <= 400 and not any(c.isspace() for c in decoded)
    inner = _collect(f"{name}={decoded}" if name and alone else decoded, depth + 1, budget)
    if not inner and alone and _LOOSE_VALUE.fullmatch(decoded) and _looks_random(decoded, 20):
        inner = [_generic(False, decoded, 0, False)]
    return [
        replace(
            hit,
            start=span[0],
            end=span[1],
            anchor=span[0],
            layers=(*layers, *hit.layers),
            plain=False,
            dense=False,
        )
        for hit in inner
    ]


def _find_hidden(text: str, words: _Words, depth: int, budget: _Budget, hits: list[_Hit]) -> None:
    done: list[tuple[int, int]] = []
    _find_kubernetes(text, depth, budget, hits, done)
    _find_logins(text, words, depth, budget, hits, done)
    _find_joined(text, depth, budget, hits)
    _find_percent(text, depth, budget, hits)
    for begin, _ in _long_words(words.text, _BASE64_TABLE):
        match = _ENCODED_TEXT.match(words.text, begin)
        if match is None:
            continue
        layer = "base64" if match.group(1) else "hex"
        decode = _decode_base64 if match.group(1) else _decode_hex
        decoded, start = decode(match.group()), words.place(begin)
        if not decoded or any(a <= start < b for a, b in done):
            continue
        name = _name_before(text[max(0, start - 160) : start])
        name = name if any(stem in name.lower() for stem in _STEMS) else ""
        span = (start, start + len(match.group()))
        hits.extend(_look_inside(decoded, name, (layer,), span, depth, budget))


def _find_kubernetes(
    text: str, depth: int, budget: _Budget, hits: list[_Hit], done: list[tuple[int, int]]
) -> None:
    """The values under `data:` of a Kubernetes secret. They are encoded, not encrypted."""
    stop = 0
    for mark in _matches(text, _K8S_KIND, ("kind:",)):
        if mark.start() < stop:
            continue  # still the same document
        begin = text.rfind("\n---", 0, mark.start()) + 1
        stop = text.find("\n---", mark.start())
        stop = stop if stop >= 0 else len(text)
        document = text[begin:stop]
        block = _K8S_DATA.search(document)
        if block is None:
            continue
        at = begin + block.end() + 1
        for line in document[block.end() + 1 :].split("\n"):
            if line.strip() and len(line) - len(line.lstrip()) <= len(block.group(1)):
                break
            entry = _K8S_ENTRY.fullmatch(line)
            if entry:
                name, span = entry.group(2), (at + entry.start(3), at + entry.end(3))
                done.append(span)
                if name.lower() not in _PLAIN_SETTINGS:
                    if not any(stem in name.lower() for stem in _STEMS):
                        name = f"{name}_secret"
                    decoded = _decode_base64(entry.group(3))
                    layers = ("kubernetes_secret", "base64")
                    hits.extend(_look_inside(decoded, name, layers, span, depth, budget))
            at += len(line) + 1


def _find_logins(
    text: str,
    words: _Words,
    depth: int,
    budget: _Budget,
    hits: list[_Hit],
    done: list[tuple[int, int]],
) -> None:
    """Docker, npm and "Authorization: Basic" keep user:password in base64."""
    marks = ("auth", "_password", "asic") if "_password" in words.text else ("auth", "asic")
    for match in _matches(text, _LOGIN, marks):
        decoded = _decode_base64(match.group(3))
        if not decoded or "\n" in decoded:
            continue
        layer = "docker_config" if match.group(1) else "npmrc" if match.group(2) else "basic_auth"
        user, colon, secret = decoded.partition(":")
        if not colon:
            if match.group(2) != "_password":
                continue
            secret = user
        span = match.span(3)
        done.append(span)
        hits.extend(_look_inside(secret, "password", (layer, "base64"), span, depth, budget))


def _find_joined(text: str, depth: int, budget: _Budget, hits: list[_Hit]) -> None:
    """ "abc" + "def": the pieces are put together before the patterns see them."""
    at, stop = text.find("+"), 0
    while at >= 0:
        left = at - 1
        while left >= max(0, at - 200) and text[left].isspace():
            left -= 1
        if at >= stop and left >= 0 and text[left] in "\"'`":
            begin = text.rfind(text[left], max(0, left - 2_000), left)
            match = _JOINED.match(text, begin) if begin >= 0 else None
            if match and match.end() > at:
                stop = match.end()
                pieces = [piece[1:-1] for piece in re.findall(_PIECE, match.group())]
                joined = "".join(pieces)
                if len(joined) >= 8 and budget.take(len(joined)):
                    name = _name_before(text[max(0, begin - 160) : begin])
                    for hit in _collect(
                        f'{name} = "{joined}"' if name else joined, depth + 1, budget
                    ):
                        if any(hit.value in piece for piece in pieces):
                            continue  # it is not split, so it is found without joining anything
                        layers = ("joined_string", *(x for x in hit.layers if x != "escaped"))
                        hits.append(
                            replace(
                                hit,
                                start=begin + 1,
                                end=stop - 1,
                                anchor=begin + 1,
                                layers=layers,
                                plain=False,
                                dense=False,
                            )
                        )
        at = text.find("+", at + 1)


def _find_percent(text: str, depth: int, budget: _Budget, hits: list[_Hit]) -> None:
    """An address inside an address, such as ?dsn=postgres%3A%2F%2F..."""
    stop = 0
    for match in _matches(text, _PERCENT, ("%",)):
        if match.start() < stop:
            continue
        begin = match.start()
        while (
            begin > max(stop, match.start() - 2_000) and text[begin - 1] not in " \t\r\n\"'`<>(){}"
        ):
            begin -= 1
        stop = match.end()
        while stop < min(len(text), begin + 4_000) and text[stop] not in " \t\r\n\"'`<>(){}":
            stop += 1
        decoded = urllib.parse.unquote(text[begin:stop])
        if len(decoded) >= 12 and "\n" not in decoded:
            hits.extend(_look_inside(decoded, "", ("percent",), (begin, stop), depth, budget))


def _collect(text: str, depth: int, budget: _Budget) -> list[_Hit]:
    """Every string in a text that may be a secret: at least what the plain list reports."""
    hits: list[_Hit] = []
    words = _Words(text)
    _find_keys(text, words, hits)
    _find_urls(text, hits)
    _find_private_keys(text, hits)
    _find_assignments(text, hits)
    if depth == 0:
        _find_loose(text, words, hits)
    if depth < MAX_DEPTH:
        _find_hidden(text, words, depth, budget, hits)
    if not hits:
        return hits
    _pair_aws(text, hits)
    hits = _merge(hits)
    exact = {hit.identity for hit in hits if hit.rank >= 2}  # for example the id of a private key
    hits = [hit for hit in hits if hit.rank >= 2 or hit.identity not in exact]
    row, begin, at = 1, 0, 0
    for hit in sorted(hits, key=lambda hit: hit.start):
        lines = text.count("\n", at, hit.start)
        if lines:
            row, begin = row + lines, text.rfind("\n", at, hit.start) + 1
        hit.row, hit.column, at = row, hit.start - begin + 1, hit.start
        _add_context(text, hit)
        if hit.rank == 0 and not hit.layers:
            _name_the_owner(hit)
    return hits


def _pair_aws(text: str, hits: list[_Hit]) -> None:
    """The secret half of an AWS key belongs to the key id next to it: one credential, two places."""
    ids = [hit for hit in hits if hit.rule == "aws_access_key" and not hit.layers]
    taken: set[int] = set()
    for hit in ids:
        best: re.Match[str] | None = None
        best_distance = 0
        for match in _AWS_HALF.finditer(text, max(0, hit.start - 400), hit.end + 400):
            value = match.group(1)
            random = any(c.isupper() for c in value) and any(c.islower() for c in value)
            if random and any(c.isdigit() for c in value) and match.start() not in taken:
                distance = abs(match.start() - hit.end)
                # The half usually follows its id, so one that stands before it counts as further.
                if match.start() < hit.start:
                    distance += 200
                if best is None or distance < best_distance:
                    best, best_distance = match, distance
        hit.facts["has_secret_half"] = "yes" if best else "no"
        if best:
            taken.add(best.start())
            half = _make("aws_secret_key", best.group(1), best.start(1), 3, plain=False)
            facts = dict(hit.facts)
            hits.append(replace(half, rule=hit.rule, identity=hit.identity, facts=facts))
    hidden = [hit for hit in hits if hit.rule == "aws_access_key" and hit.layers]
    for half in [hit for hit in hits if hit.rule == "aws_secret_key" and hit.layers]:
        owner = min(hidden, key=lambda hit: abs(hit.start - half.start), default=None)
        if owner and abs(owner.start - half.start) <= 400:
            owner.facts |= {"has_secret_half": "yes"}
            half.rule, half.rank, half.identity = owner.rule, owner.rank, owner.identity
            half.facts = dict(owner.facts)


def _merge(hits: list[_Hit]) -> list[_Hit]:
    """One hit for every stretch of text. The most exact one stays and takes over the flags of the
    others, so a plain pattern that reports the same place still counts."""

    def order(hit: _Hit) -> tuple[int, int, int, int]:
        # The first piece of a joined key often looks like a whole one, so the joined one goes first.
        joined = hit.layers[:1] == ("joined_string",)
        layers = -1 if joined else len(hit.layers)
        return -hit.rank, layers if hit.rank else -len(hit.layers), hit.start, -hit.end

    starts: list[int] = []
    kept: dict[int, list[_Hit]] = {}  # all hits with the same start have the same span
    for hit in sorted(hits, key=order):
        index = bisect.bisect_right(starts, hit.start)
        near = [i for i in (index - 1, index, index + 1) if 0 <= i < len(starts)]
        rivals = [
            r for i in near for r in kept[starts[i]] if r.start < hit.end and hit.start < r.end
        ]
        if not rivals:
            starts.insert(index, hit.start)
            kept[hit.start] = [hit]
            continue
        for rival in rivals:
            rival.plain, rival.dense = rival.plain or hit.plain, rival.dense or hit.dense
        same_blob = hit.layers and all(r.start == hit.start and r.end == hit.end for r in rivals)
        if (
            same_blob
            and all(r.identity != hit.identity and (r.rank == hit.rank or r.layers) for r in rivals)
            and (hit.rank or not any(r.rank and r.value in hit.value for r in rivals))
        ):
            kept[hit.start].append(hit)
    return [hit for start in starts for hit in kept[start]]


# -- what stands around a string ---------------------------------------------------------------

_NEAR = 2_000  # characters around a string that are looked at
_BETWEEN = " \t\"'`([{\\=:>,|?&!<*)]"
_ASSIGNS = frozenset("\"'`(=:>,|?")
_NO_NAMES = frozenset(
    "string str secretstr const final var let bearer basic token= default defaultvalue value fallback "
    "val field env getenv get environ optional any text char byte bytes b f r u or err _ it one ones this "
    "that these here now is was are new old mine go the a an of for to and use".split()
)
_DECODER = re.compile(r"(?:decode|b64|atob|from|unhex|bytes|buffer)\w*$", re.IGNORECASE)
_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|--|<!--|;|%)|\s(?:#|//|/\*)\s")
# The first words of a file when they are a comment, a docstring or a heading, and a later one.
_HEADER = re.compile(
    r"\s{0,20}(?:#!.{0,80}\n)?\s{0,20}(?:#{1,6}|//+|/\*+!?|--(?!-)|<!--|\"\"\"|''')[ \t]?([^\n]{3,400})"
)
_HEADING = re.compile(r"[ \t]{0,12}(?:#{1,6}|//|--)[ \t]([^\n]{3,400})")
_CODE_FILE = re.compile(
    r"\.(?:py|ts|tsx|js|jsx|mjs|cjs|vue|svelte|go|dart|java|kt|kts|swift|rb|php|rs|c|h|cc|cpp|cs|scala"
    r"|groovy|tf|hcl)$"
)


def _name_before(head: str) -> str:
    """The name a value is given to: the last word before it that is not a type or a call."""
    rest = head
    for step in range(4):
        bare = rest.rstrip(_BETWEEN)
        between = rest[len(bare) :]
        begin = len(bare)
        while begin > 0 and (bare[begin - 1].isalnum() or bare[begin - 1] in "_.-$"):
            begin -= 1
        name = bare[begin:]
        if step == 0 and name.lower() in ("bearer", "basic"):
            return "authorization"
        if not name or (step == 0 and not _ASSIGNS.intersection(between) and name[:1] != "-"):
            return ""
        between = between or " "
        if name.lower() not in _NO_NAMES and not (between[0] == "(" and _DECODER.search(name)):
            return name[-80:]
        rest = bare[:begin]
    return ""


def _name_parts(name: str) -> list[str]:
    return [part.lower() for part in _PARTS.findall(name)]


def _line_of(text: str, at: int) -> tuple[int, int]:
    """Begin and end of a line. Only a part of a line that is thousands of characters long."""
    begin = text.rfind("\n", max(0, at - _NEAR), at) + 1 or max(0, at - _NEAR)
    end = text.find("\n", at, at + _NEAR)
    return begin, end if end >= 0 else min(len(text), at + _NEAR)


def _parents(text: str, begin: int) -> list[str]:
    """The lines that open the blocks around a line, judged by their indentation."""
    out: list[str] = []
    line = text[begin : begin + 200].split("\n", 1)[0]
    indent = len(line) - len(line.lstrip())
    for _ in range(60):
        if indent == 0 or len(out) == 3 or begin == 0:
            break
        begin, end = _line_of(text, begin - 1)
        line = text[begin : min(end, begin + 160)]
        depth = len(line) - len(line.lstrip())
        if line.strip() and depth < indent:
            out.append(line.strip()[:100])
            indent = depth
    return out


def _headings(text: str, begin: int) -> list[str]:
    """What the file says about itself in its first line, and the last heading or comment above."""
    out = [m.group(1)[:200] for m in [_HEADER.match(text)] if m and begin > 0]
    for _ in range(40):
        if begin == 0:
            break
        begin, end = _line_of(text, begin - 1)
        match = _HEADING.match(text, begin, end)
        if match:
            out.append(match.group(1)[:200])
            break
    return out


def _add_context(text: str, hit: _Hit) -> None:
    anchor = hit.start if hit.anchor < 0 else hit.anchor
    begin = _line_of(text, anchor)[0]
    stop = _line_of(text, max(hit.start, hit.end - 1))[1]
    below = stop
    for _ in range(3):
        below = _line_of(text, below + 1)[1] if below < len(text) else below
    top = begin
    for _ in range(2):
        top = _line_of(text, top - 1)[0] if top else 0
    head = text[max(begin, anchor - 200) : anchor]
    tail = text[hit.end : min(stop, hit.end + 160)]
    above = text[max(top, begin - 300) : begin]
    parents = _parents(text, begin)
    name = _name_before(head)
    if not name and head.strip(" \t-\"'").lower().startswith(("value", "default")):
        # A Kubernetes or Terraform block: the name is on another line.
        line = above.rsplit("\n", 2)[-2] if "\n" in above else ""
        found = re.search(r"name[\"']?\s*[:=]\s*[\"']?([\w.-]{1,80})", line)
        header = re.search(r"\"([\w.-]{1,80})\"\s*\{$", parents[0]) if parents else None
        name = found.group(1) if found else header.group(1) if header else ""
    line = f"{head} {tail}".lower()
    hit.name = hit.name or name
    if not hit.name:
        last = head if head.strip(" \t-*>$#|`\"'") else above.rstrip()[-100:].rsplit("\n", 1)[-1]
        hit.said = bool(_SAYS_SECRET.search(last[-100:].lower()))
    hit.line = f"{hit.line} {line}"
    headings = _headings(text, begin)
    block = above[max(0, above.rfind("-----BEGIN ")) :]
    block = block if block[:5] == "-----" and "-----END " not in block else ""
    hit.about = " ".join((hit.about, *headings, *parents, block, line)).lower()
    around = (hit.near, *headings, *parents, above, line, text[stop : min(below, stop + 300)])
    hit.near = " ".join(around).lower()
    hit.quoted = hit.quoted and text[hit.start - 1 : hit.start] in ("'", '"', "`")
    hit.comment = hit.comment or bool(_COMMENT.search(head))


def _name_the_owner(hit: _Hit) -> None:
    """Some providers give out plain random strings. The words around them say whose key it is."""
    value, size = hit.value, len(hit.value)
    where = f"{hit.name.lower()} {hit.line if hit.name else hit.near}"
    rule = ""
    if size in (32, 40) and _HEX.fullmatch(value):
        if "twilio" in where or (hit.name.lower() == "auth_token" and "twilio" in hit.near):
            rule = "twilio_auth_token" if size == 32 else ""
        elif "datadog" in where or re.search(r"(?<![a-z])dd[_-]?(?:api|app)", where):
            rule = "datadog_api_key"
    elif (
        size == 40
        and re.fullmatch(r"[\w-]+", value)
        and re.search(r"cloudflare|(?<![a-z])cf_", where)
    ):
        rule = "cloudflare_token"
    elif size == 40 and _AWS_HALF.fullmatch(value) and re.search(r"aws|secret_?access", where):
        rule = "aws_secret_key"
    elif size == 88 and re.fullmatch(r"[A-Za-z0-9+/]{86}==", value):
        rule = "azure_storage_key"
    elif hit.name.lower().endswith("_authtoken") and _UUID.fullmatch(value):
        rule = "npm_token"
    if rule:
        hit.rule, hit.rank = rule, 1


# -- features ----------------------------------------------------------------------------------

_WORDS = frozenset(
    """
    about access account action active address admin after agent alert allow amount analytics apple
    application archive area array asset assign async auth author auto autumn away backend backup
    balance bank base basic batch before begin below beta billing black block blue board body boolean
    bottom branch bridge browser bucket budget build builder bundle button bypass cache call cancel card
    care carrier cart case cash center chain change channel charge chart chat check child city class
    clean clear click client clock close cloud cluster code cold collect color column comment commit
    common company compile complete component config connect console constant consumer contact container
    content context control cookie copy core correct count counter courier create credential critical
    current custom customer daily dark dash dashboard data database date debug default delete delivery
    demo deploy depot design desktop detail device digest direct directory disable dispatch display
    distance document domain double down download draft drag dragon driver drop dummy each early edge edit
    editor element email empty enable encode engine enter entity entry environment equal error event every
    example exchange execute exit expire export express extra factory failed false fast feature fetch field
    file filter final find first fixed fleet flow fold folder font food footer force format forward frame
    free friend from front full function future game gateway general generate getter global gold good
    google grant graph green grid group guest guide handle handler hard hash header health hello help here
    hidden high history holder home host hour house icon image import index info initial inner input insert
    inside install instance integer internal invalid invoice island issue item java join just keep kitchen
    label language large last latest launch layer layout lead left length letter level library license light
    limit line link list live load local location lock login logo logout long look loop lorem lunch machine
    mail main manager manual maps mark market master match maximum member memory menu merge message method
    metric middle migration minimum missing mobile mode model module monday money monitor monkey month more
    morning move multi music name native nested network never next night node none normal note notify null
    number object offer office offline online only open operation option orange order other output owner
    package page panel parent parse partner pass passphrase password path pattern pause payment pending
    people phone photo picker pickup pink place placeholder plain plan platform player please point policy
    pool port position post power prefix premium preview previous price primary print private process
    product production profile program project promise property provider proxy public publish pull purple
    push query queue quick random range rate read ready real reason receipt receive record recover refresh
    region register release reload remote remove render repeat replace reply report repository request reset
    resource response rest restaurant result retry return review rider right role root route router rules
    safe sale same sample save scale scan schedule schema screen script search season second secret section
    secure security select send sender sequence server service session setting setup shared shift shop short
    show side sign signal silver simple single site size skip sleep slot small smart snap social socket
    some sort source space special speed spring staging stage standard start state static status step stock
    stop storage store stream street string strong style subject submit success suite summary summer sunday
    super support switch symbol sync system table target task team template temporary tenant test text than
    that theme then this thread through ticket time timeout title today toggle token tool total trace track
    tracking traffic transaction transfer translate tree trigger true trust type under union unique unit
    unknown until update upload upper upstream usage user username util valid validate value variable vault
    vendor verify version video view visible wait wallet warehouse warning watch water weather webhook
    welcome well when where white widget width window winter with without word work worker workflow
    workspace world wrap write wrong year yellow your zone
    """.split()
)
_WORD_SIZES = tuple(range(12, 3, -1))
_WORD_STARTS = frozenset(word[:4] for word in _WORDS)
_RUNS = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_BOTH_WAYS = " ".join((*_RUNS, *(run[::-1] for run in _RUNS)))
_RUN_STARTS = frozenset(_BOTH_WAYS[i : i + 4] for i in range(len(_BOTH_WAYS) - 3))
_SECRET_PARTS = frozenset(
    "password passwords passwd pwd pass passphrase secret secrets token tokens key keys apikey credential "
    "credentials creds auth dsn pat webhook private signing encryption authtoken authorization".split()
)
_HASH_PARTS = frozenset(
    "hash hashes hashed sha sha1 sha256 sha512 md5 digest checksum integrity etag commit revision rev "
    "fingerprint thumbprint bcrypt argon2 crc signature".split()
)
_PUBLIC_PARTS = frozenset("public publishable pub anon publickey pubkey".split())
_TEST_PARTS = frozenset("test tests testing sandbox".split())
# Words that turn a "key" or a "token" into something else when they follow it: token_url, key_id ...
_SETTING_AFTER = frozenset(
    """
    id ids uuid guid version build trace span cursor page next continuation path url uri endpoint name
    label type count length size limit ttl expiry expires expiration expired lifetime field column prefix
    suffix param header index event locale translation i18n max min num number usage reset policy hint
    placeholder title text help error regex pattern format rule rules bucket algorithm alg method class
    widget store manager service factory resolver validator schema model table required enabled visible
    strength ref reference arn kid issuer audience scope scopes provider source group map row order item
    app client user domain server host port tenant project pool role member
    """.split()
)
# ... and when they stand before it: cache_key, image_key, page_token. A map token opens something.
_BEFORE_KEY = frozenset(
    """
    cache page next continuation cursor sort partition primary foreign idempotency dedupe object file
    storage index route routing topic queue event locale translation i18n row column table field group map
    source item order version build trace span device push request correlation resume sync lock image
    photo picture media asset document attachment upload download folder bucket avatar logo icon font
    """.split()
)
_BEFORE_TOKEN = frozenset("page next continuation cursor resume idempotency csrf xsrf".split())
_WEAK_PARTS = frozenset("key keys token tokens".split())
# These say that the key opens something, whatever else is in the name: routing_api_key.
_OPENS = frozenset("api access secret private auth signing encryption service master".split())
_PLACEHOLDER = re.compile(
    r"example|sample|dummy|fake|mock|placeholder|change.{0,2}(?:me|this|it)|replace|your|insert|todo"
    r"|(?:to|be).?fill|fill.{0,2}(?:me|this|in)|paste.?(?:your|it|the)"
    r"|redacted|masked|removed|foobar|lorem|xxx|\*{3}|•|\.{3}|…|<[^<>]{1,60}>|0{6}|1{6}|(?:123|abc){2}"
    r"|not.?a?.?real|^(?:password|passwd|passw0rd|pass|secret|token|admin|root|postgres|test|guest|none"
    r"|null|nil|true|false|undefined|default|empty|string|redis|rabbitmq|mysql|mongo|minio(?:admin)?"
    r"|user|key|value|todo|tbd|foo|bar|abc|qwerty|letmein|hunter2|x+)[0-9!@#._-]{0,6}$",
    re.IGNORECASE,
)
# SHA-256 of keys from public documentation that look real (jwt.io, GitHub, Telegram, SendGrid, the
# Azure emulators), so that no key is written here.
_PUBLISHED = frozenset(
    """
    0011cc25eb4320717494 02091175c1ae3023fb1e 0b5dd075ccdd03c42f4e 3543c50b0cb9cea8e55e
    797c0ce414586cc8eb69 7f75367e7881255134e1 82e74299544e00738f9c aa6547439583c3a275d4
    bc3ae723f57c6b9e3fd8
    """.split()
)
_REFERENCE = re.compile(
    r"^\$[A-Za-z_(]|\$\{|\$\(|\{\{|^%[({]?[A-Za-z_]+[)}%]|^<%|os\.environ|getenv|process\.env"
    r"|^!?(?:vault|ssm|secretsmanager|op|gcp-?sm|aws-?sm|azurekeyvault|akv|keyring|doppler|infisical|env"
    r"|file|ref|sm|secret|kv)[:/]|^arn:aws|^projects/[\w-]+/secrets|^https?://"
    r"|^(?:var|local|data|module|secrets|config|settings|env|self|this|process|os|app|ctx|req|request"
    r"|params|props|args|opts|options|cfg|conf|widget|state|user|response|result|credentials)\.",
    re.IGNORECASE,
)
_ENCRYPTED_VALUE = re.compile(
    r"ENC\[|AQICAH|gAAAAA|vault:v[0-9]|\$ANSIBLE|U2FsdGVkX1|Ag[A-D][A-Za-z0-9+/]{200}|secure:"
)
_ENCRYPTED_NEAR = re.compile(
    r"encrypted|ciphertext|cipher_|sealed|ansible_vault|!vault|(?<![a-z])(?:kms|sops)|begin (?:age|pgp)"
    r"|decrypt"
)
_HASH_VALUE = re.compile(
    r"\$(?:2[abxy]?|argon2(?:id|i|d)|pbkdf2|scrypt|5|6|1|y|apr1)\$|\{s?sha|\{md5|sha(?:1|256|384|512)[-:]"
    r"|pbkdf2[_:]|scrypt[:$]|bcrypt[_:$]|md5[:$]",
    re.IGNORECASE,
)
_HASH_LINE = re.compile(
    r"(?<![a-z])(?:integrity|sha-?(?:1|224|256|384|512)(?:sum)?|md5(?:sum)?|checksum|digest|bcrypt|argon2"
    r"|commit|revision|resolved|changeset|git (?:show|revert|diff|log|checkout)|cherry-?pick(?:ed)?"
    r"|revert(?:s|ed)?|merged?)(?![a-z])"
)
_HASH_LENGTHS = (40, 64, 96, 128)  # SHA-1 and git, SHA-256, SHA-384, SHA-512 in hexadecimal
# Numbers of things: UUID, ULID, chats, Twilio accounts, Google client ids, phones that get messages.
_IDENTIFIER_VALUE = re.compile(
    r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|01[0-9A-HJKMNP-TV-Z]{24}|[A-Z]{2}[0-9a-f]{32}"
    r"|[0-9]{6,}-[a-z0-9]{32}\.apps\.googleusercontent\.com|[+-]?[0-9]{5,20}|[\w-]{11,22}:APA91b[\w-]{60,}"
)
# The first letters of pictures, fonts, archives and documents in base64.
_FILE_VALUE = re.compile(
    r"iVBORw0KGgo|/9j/|R0lGOD|UklGR|PHN2Zy|PD94bW|d09G[MR]|AAEAAAA|T1RUTw|JVBERi0|UEsDB|H4sI|AAABAA"
)
_BASE64_VALUE = re.compile(r"[A-Za-z0-9+/]{16,4000}={0,2}")
_PUBLIC_NEAR = re.compile(
    r"public[_ -]?(?:key|half)|publishable|begin (?:public|certificate)|ssh-(?:rsa|ed25519)|safe to (?:share|expose"
    r"|publish)|may be public|\"role\": \"anon\""
)
_PUBLIC_VALUE = re.compile(
    r"pk_(?:live|test)_|pk\.eyJ|ssh-(?:rsa|ed25519)|-----BEGIN (?:PUBLIC|CERT)|age1[a-z0-9]{58}$"
)
_EXAMPLE = re.compile(
    r"(?<![a-z])(?:examples?|samples?|dummy|fakes?|mock(?:ed|s)?|placeholders?|stub(?:bed)?|fixtures?"
    r"|change[ _-]?me|replace(?: this| me)?(?: with)?|your[ _-]\w+|for instance|illustrat\w+|fictional"
    r"|made[ -]?up|lorem|foo|foobar|synthetic|not (?:a )?(?:real|valid)|unreal|pretend|bogus"
    r"|john doe|jane doe|1234567890)(?![a-z])|@example\.|//example\."
)
_REVOKED = re.compile(
    r"(?<![a-z])(?:revoked|rotated|expired|deactivated|disabled|deleted|invalidated|retired|cancelled"
    r"|decommissioned|no longer (?:valid|works?|active|in use|accepted)|(?:is|are|was|now) dead"
    r"|useless (?:now|by now))(?![a-z])"
)
_ADMISSION = re.compile(
    r"(?<![a-z])(?:todo|fixme|hack|temp|temporary|temporarily|for now|hard-?coded|workaround|quick fix"
    r"|remove (?:this|before|later|me|it)|(?:do not|don'?t|never) (?:commit|push|share)"
    r"|move (?:this |it |these )?(?:in)?to (?:the )?(?:vault|env|secrets?|a safe)|until (?:we|the|i)"
    r"|here(?:'s| is| you go)|use (?:this|mine)|just use|same (?:key|password|token) as)(?![a-z])"
)
_PRODUCTION = re.compile(r"(?<![a-z])(?:prod|prd|production|live)(?![a-z])")
_PARTNER = re.compile(
    r"(?<![a-z])(?:user(?:name)?|login|host(?:name)?|account_sid|client_?id|endpoint|server|dbname|database"
    r"|access_key_id|base_?url|region|email|from_?number)(?![a-z])[\"']?\s{0,20}[:=]"
)


@dataclass(frozen=True)
class _Place:
    """What the path says about the file."""

    test: bool
    example: bool
    docs: bool
    generated: bool
    config: bool
    code: bool


_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|testdata|test_data|integration_test|fixtures?|mocks?|__mocks__"
    r"|__fixtures__|stubs?|cypress)/|(?:^|/)(?:test_|conftest)[^/]*$"
    r"|[._-](?:test|tests|spec|mock|mocks|fixture|fixtures|stories)\.[a-z]+$"
)
_EXAMPLE_PATH = re.compile(
    r"(?:^|/)(?:examples?|samples?|templates?|boilerplate|demo)/|\.(?:example|sample|template|dist|tmpl)$"
    r"|(?:^|[/._-])(?:example|sample|template)[._-]"
)
_DOCS_PATH = re.compile(
    r"(?:^|/)(?:docs?|documentation|tutorials?|wiki|runbooks?|postmortems?|adr|notes)/"
    r"|\.(?:md|mdx|rst|adoc|txt)$|(?:^|/)(?:readme|changelog|contributing)[^/]*$"
)
_GENERATED_PATH = re.compile(
    r"(?:^|/)(?:node_modules|vendor|dist|build|out|\.next|coverage|generated|third_party|\.dart_tool"
    r"|target|__snapshots__|public/assets)/|\.min\.(?:js|css)$|\.(?:map|snap|lock|sum)$|[._-]lock\.\w+$"
    r"|\.(?:g|freezed|pb)\.\w+$|\.lock\.hcl$|bundle\.js$"
)
_CONFIG_PATH = re.compile(
    r"(?:^|/)\.env(?:\.[\w-]+)?$|\.(?:tfvars|env|ini|cfg|conf|properties|toml|npmrc|pem|key|json|ya?ml)$"
    r"|(?:^|/)(?:\.npmrc|\.netrc|\.pypirc|dockerfile|jenkinsfile|makefile)[^/]*$"
    r"|(?:^|/)(?:config|configs|conf|settings|deploy|k8s|kubernetes|helm|charts?|infra|secrets?|environments?"
    r"|\.github)(?:/|\.\w+$)"
)


@lru_cache(maxsize=512)
def _place(path: str) -> _Place:
    low = path.replace("\\", "/").lower()
    example = bool(_EXAMPLE_PATH.search(low))
    return _Place(
        test=bool(_TEST_PATH.search(low)),
        example=example,
        docs=bool(_DOCS_PATH.search(low)),
        generated=bool(_GENERATED_PATH.search(low)),
        config=not example and bool(_CONFIG_PATH.search(low)),
        code=bool(_CODE_FILE.search(low)),
    )


@lru_cache(maxsize=4_096)
def _random_entropy(size: int, letters: int) -> float:
    """The entropy that a random string of this size has on average."""
    total, chance = 0.0, (1 - 1 / letters) ** size  # of a letter that does not appear at all
    for count in range(1, size + 1):
        chance *= (size - count + 1) / count / (letters - 1)
        total -= chance * count / size * math.log2(count / size)
    return letters * total


def _randomness(core: str) -> float:
    """Entropy compared with a random string of the same length and alphabet: 1 is random."""
    if len(core) < 2:
        return 0.0
    if _HEX.fullmatch(core):
        letters = 16
    else:
        signs = {c for c in core if not c.isalnum()}
        letters = 26 * (core != core.upper()) + 26 * (core != core.lower())
        letters += 10 * bool(_DIGIT.search(core)) + min(30, 2 * len(signs))
    usual = _random_entropy(len(core), max(letters, 10))
    return min(1.1, entropy(core) / usual) if usual else 0.0


def _word_share(core: str) -> float:
    """The share of the characters that belong to ordinary words."""
    low, at, covered = core.lower(), 0, 0
    while at < len(low) - 3:
        if low[at : at + 4] in _WORD_STARTS:
            size = next((n for n in _WORD_SIZES if low[at : at + n] in _WORDS), 0)
        else:
            size = 0
        covered += size
        at += size or 1
    return min(1.0, covered / len(core)) if core else 0.0


def _class_changes(core: str) -> float:
    """How often a capital, a small letter, a digit and a sign follow each other."""
    kinds = [
        "a" if c.islower() else "A" if c.isupper() else "0" if c.isdigit() else "-" for c in core
    ]
    changes = sum(kinds[i] != kinds[i + 1] for i in range(len(kinds) - 1))
    return changes / (len(kinds) - 1) if len(kinds) > 1 else 0.0


def _run_share(core: str) -> float:
    """The share of the characters in runs of at least four such as 1234, dcba or qwer."""
    low, at, covered = core.lower(), 0, 0
    while at < len(low) - 3:
        size = 4 if low[at : at + 4] in _RUN_STARTS and " " not in low[at : at + 4] else 0
        while size and at + size < len(low) and low[at : at + size + 1] in _BOTH_WAYS:
            size += 1
        covered += size
        at += size or 1
    return min(1.0, covered / len(core)) if core else 0.0


def _repeat_share(core: str) -> float:
    """The share of characters that only repeat: 0000, xxxx, abcabcabc."""
    if not core:
        return 0.0
    runs = sum(len(m.group()) for m in re.finditer(r"(.)\1{3,}", core, re.DOTALL))
    for period in range(1, min(17, len(core) // 2 + 1)):
        if core[period:] == core[:-period]:
            return 1.0
    return runs / len(core)


def _names_a_setting(parts: Sequence[str]) -> bool:
    """token_url, password_field and cache_key do not name a secret, routing_api_key does."""
    at = max((i for i, part in enumerate(parts) if part in _SECRET_PARTS), default=-1)
    if not _SETTING_AFTER.isdisjoint(parts[at + 1 :]):
        return True
    if at < 0 or parts[at] not in _WEAK_PARTS or not _OPENS.isdisjoint(parts):
        return False
    before = _BEFORE_KEY if parts[at].startswith("key") else _BEFORE_TOKEN
    return not before.isdisjoint(parts[:at])


def _is_data(value: str) -> bool:
    """A picture or a file in base64, or a text such as the place in a list: {"after": 120}."""
    if _FILE_VALUE.match(value):
        return True
    plain = value.replace("-", "+").replace("_", "/")
    return bool(_BASE64_VALUE.fullmatch(plain) and _decode_base64(plain))


def _is_code(hit: _Hit, place: _Place) -> bool:
    """A name or a path such as settings.mapsKey or exports/2026/parcels.csv, not a fixed value."""
    if hit.rank:
        return False
    if place.code and not (hit.quoted or hit.comment or hit.layers):
        return True
    parts = re.findall(r"[A-Za-z]+|[0-9]+", hit.core)
    letters, digits = sum(map(str.isalpha, hit.core)), sum(map(str.isdigit, hit.core))
    if not letters or (hit.rule == "generic_password" and digits > 1):
        return False
    if digits <= 1 and _class_changes(hit.core) < 0.4:
        return True
    # Words, years and numbers between dots, dashes and slashes, nothing mixed.
    pieces = [piece for piece in re.split(r"[^A-Za-z0-9]+", hit.core) if piece]
    plain = [p for p in pieces if p.isdigit() or (p.isalpha() and p in (p.lower(), p.upper()))]
    return 1 < len(pieces) <= len(parts) and sum(map(len, plain)) >= 0.8 * (letters + digits)


def _published(value: str) -> bool:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:20] in _PUBLISHED


def _features(hit: _Hit, place: _Place) -> tuple[float, ...]:
    """The numbers the classifier sees, in the order of FEATURES."""
    core = hit.core[:200]
    names = _name_parts(
        hit.name.lower().replace("access_key_id", "access_key") if "_" in hit.name else hit.name
    )
    parts = set(names)
    checksum = {"valid": 1.0, "invalid": -1.0}.get(hit.facts.get("checksum", ""), 0.0)
    local = hit.facts.get("host_scope") == "local" or (
        not hit.facts.get("host") and ("localhost" in hit.near or "127.0.0.1" in hit.near)
    )
    secret_name = (
        hit.said
        or hit.rule == "generic_password"
        or bool(parts & _SECRET_PARTS)
        or any(stem in hit.name.lower() for stem in _STEMS)
    )
    # WEATHER_API_KEY and HUB_TOKEN say what they are, "source key" or a sentence could mean anything.
    clear = bool(parts & (_SECRET_PARTS - {"key", "keys"})) or not _OPENS.isdisjoint(parts)
    # A key with a format of its own is neither a hash nor encrypted, whatever it is called.
    unknown = hit.rank < 2
    flags = (
        bool(_PLACEHOLDER.search(core) or _published(hit.value)),
        "k_test_" in hit.value or bool(parts & _TEST_PARTS),
        bool(
            parts & _PUBLIC_PARTS
            or _PUBLIC_VALUE.match(hit.value)
            or _PUBLIC_NEAR.search(hit.line + hit.about)
        ),
        _is_code(hit, place),
        bool(_REFERENCE.search(core)),
        bool(_ENCRYPTED_VALUE.match(hit.value) or (unknown and _ENCRYPTED_NEAR.search(hit.near))),
        unknown
        and bool(
            parts & _HASH_PARTS
            or _HASH_VALUE.search(f"{hit.value} {hit.line}")
            or _HASH_LINE.search(hit.line)
        ),
        unknown
        and len(hit.value) in _HASH_LENGTHS
        and not clear
        and bool(_HEX.fullmatch(hit.value)),
        unknown and (_names_a_setting(names) or bool(_IDENTIFIER_VALUE.fullmatch(hit.value))),
        unknown and _is_data(hit.value),
        secret_name,
        unknown and bool(hit.name) and not secret_name,
        bool(_EXAMPLE.search(hit.near)),
        bool(_REVOKED.search(hit.near)),
        bool(_ADMISSION.search(hit.near)),
        bool(_PRODUCTION.search(hit.name.lower() + " " + hit.near)),
        place.test,
        place.example,
        place.docs,
        place.generated,
        place.config,
        bool(set(hit.layers) - {"escaped"}),
        hit.facts.get("has_secret_half") == "yes"
        or hit.rank == 2
        or bool(_PARTNER.search(hit.near)),
        local,
    )
    # The first numbers stop growing where generated keys begin: more of it says nothing new.
    return (
        min(1.0, _randomness(core) / 0.93),
        min(1.0, _class_changes(core) / 0.4),
        _word_share(core),
        _run_share(core),
        _repeat_share(core),
        checksum,
        float(hit.rank > 0),
        min(1.0, len(core) / 24),
        *map(float, flags),
    )


def _judge(values: Sequence[float]) -> tuple[float, tuple[Reason, ...]]:
    """Probability, and the largest contributions to it."""
    shares = []
    for value, key in zip(values, FEATURES):  # noqa: B905
        mean, spread, weight = WEIGHTS[key]
        shares.append((weight * (value - mean) / spread, key))
    total = INTERCEPT + sum(share for share, _ in shares)
    largest = sorted(shares, key=lambda pair: -abs(pair[0]))[:6]
    probability = 1 / (1 + math.exp(-max(-35.0, min(35.0, total))))
    reasons = (Reason(key, round(share, 3)) for share, key in largest if abs(share) >= 0.05)
    return probability, tuple(reasons)


def scan_text(text: str, path: str = "") -> list[Finding]:
    """Every string that may be a secret, sorted by position, also those that are probably harmless.

    A credential appears once per line. The two halves of an AWS key are one credential: they have the
    same identity and the same probability, on two lines."""
    place = _place(path)
    found: dict[tuple[str, int], Finding] = {}
    judged: dict[str, tuple[float, tuple[Reason, ...]]] = {}
    # A key id comes before its secret half, which takes over the probability.
    for hit in sorted(_collect(text, 0, _Budget()), key=lambda hit: hit.identity != hit.value):
        same = found.get((hit.identity, hit.row))
        if same:
            found[hit.identity, hit.row] = _twice(same, hit)
            continue
        half = hit.rule == "aws_access_key" and hit.identity != hit.value
        if half and hit.identity in judged:
            probability, reasons = judged[hit.identity]
        else:
            probability, reasons = _judge(_features(hit, place))
            judged.setdefault(hit.identity, (probability, reasons))
        environment = _environment(hit.name, hit.facts.get("host", ""), path)
        found[hit.identity, hit.row] = Finding(
            rule=hit.rule,
            secret=hit.value,
            identity=hit.identity,
            mask=mask_of(hit.shown or hit.value),
            line=hit.row,
            column=hit.column,
            length=hit.end - hit.start,
            layers=hit.layers,
            facts={**hit.facts, "environment": environment} if environment else hit.facts,
            probability=probability,
            verdict=verdict_of(probability),
            reasons=reasons,
            regex_hit=hit.plain,
            entropy_hit=hit.dense,
        )
    return sorted(found.values(), key=lambda f: (f.line, f.column, f.rule))


def _twice(first: Finding, second: _Hit) -> Finding:
    """The same credential twice on one line is one finding, and its span covers both."""
    begin = min(first.column, second.column)
    end = max(first.column + first.length, second.column + second.end - second.start)
    return replace(
        first,
        column=begin,
        length=end - begin,
        regex_hit=first.regex_hit or second.plain,
        entropy_hit=first.entropy_hit or second.dense,
    )


# -- the command line: reading folders and git -------------------------------------------------

_SKIPPED = frozenset(
    ".git .hg .svn node_modules .venv venv __pycache__ .tox .mypy_cache .ruff_cache .pytest_cache".split()
)
# A repository can be hostile: its settings must not start a program while it is read.
_GIT = (
    "git",
    "-c",
    "core.quotepath=off",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "log.showSignature=false",
)
_PATCH = "-p -U0 -M --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/".split()
_HUNK = re.compile(rb"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class UsageError(Exception):
    """Something the person at the keyboard can solve. The text is all that is shown."""


@dataclass(frozen=True)
class Located:
    """A finding with its file and, from the history, the commit that added it."""

    finding: Finding
    path: str
    line: int
    commit: str = ""
    author: str = ""
    at: str = ""
    still_there: bool = True


@dataclass
class _Change:
    """The lines that one commit added to one file."""

    path: str
    commit: str = ""
    author: str = ""
    at: str = ""
    lines: list[tuple[int, str]] = field(default_factory=list)
    size: int = 0

    def add(self, number: int, line: bytes) -> None:
        self.size += len(line) + 1
        if self.size > MAX_FILE:
            self.lines = []  # data, not code
            return
        if self.lines and self.lines[-1][0] != number - 1:
            self.lines.append((0, ""))  # between two places of the file
        self.lines.append((number, line.decode("utf-8", "replace")))

    def scan(self) -> Iterator[Located]:
        text = "\n".join(line for _, line in self.lines)
        for finding in scan_text(text, self.path):
            line = self.lines[finding.line - 1][0]
            yield Located(finding, self.path, line, self.commit, self.author, self.at)


def _git(folder: str, *arguments: str, data: bytes = b"") -> bytes | None:
    """What git prints, None when it fails or is not installed."""
    try:
        done = subprocess.run(  # noqa: S603
            [*_GIT, "-C", folder, *arguments], input=data, capture_output=True, check=False
        )
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


def _top_of(folder: str) -> str:
    """The top folder of the repository, "" outside of one."""
    return os.fsdecode(_git(folder, "rev-parse", "--show-toplevel") or b"").strip()


def _need_git(folder: str) -> str:
    top = _top_of(folder)
    if not top:
        raise UsageError(f"This is not a git repository, or git is missing: {folder}")
    return top


def _text_of(data: bytes) -> str:
    """The text of a file, "" for pictures, programs and other binary data."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # PowerShell writes files like this
        return data.decode("utf-16", "replace")
    return "" if b"\0" in data[:8_000] else data.decode("utf-8-sig", "replace")


def _files(target: str) -> Iterator[tuple[str, str]]:
    """Name and path of every file. In a repository, git leaves out what .gitignore names."""
    if os.path.isfile(target):
        yield target.replace(os.sep, "/"), target
        return
    top = _top_of(target)
    ask = ("ls-files", "-z", "--full-name", "--cached", "--others", "--exclude-standard")
    listed = _git(target, *ask) if top else None
    if listed is not None:
        for name in sorted(set(os.fsdecode(listed).split("\0")) - {""}):
            yield name, os.path.join(top, name)
        return
    for folder, folders, names in os.walk(target):
        folders[:] = sorted(name for name in folders if name not in _SKIPPED)
        for name in sorted(names):
            path = os.path.join(folder, name)
            yield os.path.relpath(path, target).replace(os.sep, "/"), path


def _read(path: str) -> str:
    """The text of a file that is small enough. Links are skipped, they can leave the folder."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE:
            return ""
        with open(path, "rb") as file:
            return _text_of(file.read(MAX_FILE))
    except OSError:
        return ""


def _scan_files(target: str) -> tuple[list[Located], str]:
    found, count = [], 0
    for name, path in _files(target):
        text = _read(path)
        count += bool(text)
        found += [Located(finding, name, finding.line) for finding in scan_text(text, name)]
    return found, _count(count, "file")


def _changes(lines: Iterable[bytes]) -> Iterator[_Change]:
    """The parts of a patch without context lines. Numbers in the patch say what is content, so that
    a file which contains a patch cannot confuse this."""
    change = _Change("")
    removed = added = number = 0
    for raw in lines:
        line = raw.rstrip(b"\n")
        sign = line[:1]
        if removed > 0 or added > 0:
            if sign == b"+":
                change.add(number, line[1:].rstrip(b"\r"))
                added, number = added - 1, number + 1
            elif sign == b"-":
                removed -= 1
        elif line.startswith((b"commit\0", b"diff --git ")):
            if change.path and change.lines:
                yield change
            parts = line.decode("utf-8", "replace").split("\0")
            if len(parts) == 4:
                change = _Change("", parts[1], parts[2].partition("@")[0].strip()[:80], parts[3])
            else:
                change = _Change("", change.commit, change.author, change.at)
        elif line.startswith(b"+++ "):
            change.path = _patch_path(line[4:])
        elif line.startswith(b"@@ "):
            match = _HUNK.match(line)
            if match:
                removed, added = int(match.group(1) or 1), int(match.group(3) or 1)
                number = int(match.group(2))
    if change.path and change.lines:
        yield change


def _patch_path(written: bytes) -> str:
    """git puts names with quotes or tabs into quotes, and a tab behind names with spaces."""
    name = os.fsdecode(written).rstrip("\t\r")
    if name.startswith('"'):
        name = re.sub(r"\\(.)", r"\1", name.strip('"'))
    return "" if name == "/dev/null" else name[2:]


def _objects(folder: str, names: Sequence[str]) -> Iterator[bytes]:
    """The contents of objects in the order of their names, with one process for many of them."""
    for first in range(0, len(names), 100):
        part = names[first : first + 100]
        asked = os.fsencode("\n".join(part) + "\n")
        answer, at = _git(folder, "cat-file", "--batch", data=asked) or b"", 0
        for _ in part:
            end = answer.find(b"\n", at)
            size = answer[at:end].rpartition(b" ")[2] if end >= 0 else b""
            if size.isdigit():
                yield answer[end + 1 : end + 1 + int(size)]
                at = end + 2 + int(size)
            else:  # "... missing"
                yield b""
                at = end + 1 if end >= 0 else len(answer)


def _scan_staged(folder: str) -> tuple[list[Located], str]:
    """The lines that the next commit adds, read together with the rest of their files."""
    _need_git(folder)
    patch = _git(folder, "diff", "--cached", *_PATCH) or b""
    changes = [change for change in _changes(patch.split(b"\n")) if "\n" not in change.path]
    found: list[Located] = []
    contents = _objects(folder, [f":{change.path}" for change in changes])
    for change, data in zip(changes, contents):  # noqa: B905
        new = {number for number, _ in change.lines}
        inside = scan_text(_text_of(data), change.path)
        found += [Located(f, change.path, f.line) for f in inside if f.line in new]
    return found, _count(len(changes), "staged file")


def _in_head(folder: str) -> set[str]:
    """The identities of all that is in the newest version of the code."""
    listed = _git(folder, "ls-tree", "-r", "-l", "-z", "--full-tree", "HEAD") or b""
    names, objects = [], []
    for entry in listed.split(b"\0"):
        head, _, written = entry.partition(b"\t")
        part = head.split()  # mode, type, object, size
        if (
            len(part) == 4
            and part[0] != b"120000"
            and part[3].isdigit()
            and int(part[3]) <= MAX_FILE
        ):
            names.append(os.fsdecode(written))
            objects.append(part[2].decode())
    out: set[str] = set()
    for name, data in zip(names, _objects(folder, objects)):  # noqa: B905
        out.update(finding.identity for finding in scan_text(_text_of(data), name))
    return out


def _scan_history(folder: str) -> tuple[list[Located], str]:
    """Every commit of every branch, the oldest first: a secret counts where it was added."""
    _need_git(folder)
    commits = int(_git(folder, "rev-list", "--all", "--count") or 0)
    if (_git(folder, "rev-parse", "--is-shallow-repository") or b"").strip() == b"true":
        _say("This is a shallow clone. Older commits are missing here and were not read.")
    ask = ("log", "--all", "--reverse", "--format=commit%x00%H%x00%an%x00%aI", *_PATCH)
    first: dict[tuple[str, str], Located] = {}
    with subprocess.Popen(  # noqa: S603
        [*_GIT, "-C", folder, *ask], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        for change in _changes(process.stdout or ()):
            for item in change.scan():
                first.setdefault((item.finding.identity, item.path), item)
    if process.returncode:
        raise UsageError(f"git could not read the history of {folder}")
    now = _in_head(folder) if first else set()
    found = [replace(item, still_there=item.finding.identity in now) for item in first.values()]
    return found, _count(commits, "commit")


# -- the command line: reports and uploads -----------------------------------------------------

_HOOK = """#!/bin/sh
# Installed by Kashif: it stops a commit that contains a secret.
# To commit anyway: git commit --no-verify
exec {python} {script} scan --staged --quiet
"""
_BATCH = 500  # findings in one request


def _say(message: str) -> None:
    sys.stdout.flush()
    print(message, file=sys.stderr, flush=True)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _visible(text: str) -> str:
    """Names of files and people can contain signs that would move the cursor."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _without_secret(item: Located) -> dict[str, Any]:
    """A finding for other programs. Nothing else about a finding leaves this process."""
    finding = item.finding
    return {
        "rule": finding.rule,
        "mask": finding.mask,
        "path": item.path[-300:],
        "line": item.line,
        "commit": item.commit or None,
        "author": item.author or None,
        "committedAt": item.at or None,
        "stillThere": item.still_there,
        "layers": list(finding.layers)[:6],
        "facts": finding.facts,
        "probability": round(finding.probability, 4),
        "reasons": [{"key": reason.key, "weight": reason.weight} for reason in finding.reasons],
    }


def _json_report(shown: list[Located], read: str) -> str:
    findings = [
        {
            **_without_secret(item),
            "name": RULES[item.finding.rule].name,
            "column": item.finding.column,
            "verdict": item.finding.verdict,
        }
        for item in shown
    ]
    return json.dumps({"version": VERSION, "read": read, "findings": findings}, indent=2)


def _text_report(shown: list[Located], paint: bool) -> str:
    def color(code: int, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if paint else text

    out = []
    for item in shown:
        finding = item.finding
        sure = f"{min(99, round(finding.probability * 100))}% sure"
        out.append(
            f"{color(1, f'{_visible(item.path)}:{item.line}')}  {RULES[finding.rule].name}"
            f"  {finding.mask}  {color(31 if finding.verdict == 'leak' else 33, sure)}"
        )
        out += [f"    {REASONS[r.key][0 if r.weight > 0 else 1]}" for r in finding.reasons[:2]]
        if finding.layers:
            out.append(f"    Hidden in: {', '.join(LAYERS[layer] for layer in finding.layers)}")
        if item.commit:
            state = "still in the code" if item.still_there else "deleted, but still in the history"
            out.append(
                f"    Added by {_visible(item.author)} on {item.at[:10]} in {item.commit[:10]}, {state}"
            )
        out.append("")
    return "\n".join(out)


def _summary(shown: list[Located], read: str) -> str:
    if not shown:
        return f"No leaked secrets in {read}."
    secrets = _count(len({item.finding.identity for item in shown}), "leaked secret")
    places = _count(len(shown), "place")
    return (
        f"{secrets} at {places} in {read}.\n"
        "Revoke them first. A line that is deleted stays in the history of git."
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the key to another server."""

    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


def _server(address: str) -> str:
    try:
        parts = urllib.parse.urlsplit(address)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise UsageError("The address of the upload is not valid.") from None
    local = host in ("localhost", "127.0.0.1", "::1")
    if not host or not (parts.scheme == "https" or (parts.scheme == "http" and local)):
        raise UsageError("The address of the upload has to start with https://")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise UsageError("The address of the upload contains more than a server and a path.")
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def _call(address: str, key: str, body: Any = None) -> dict[str, Any]:
    """One request. Its errors are told without the key and without the content."""
    request = urllib.request.Request(  # noqa: S310
        address,
        None if body is None else json.dumps(body).encode(),
        {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "User-Agent": f"kashif/{VERSION}",
        },
    )
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=15) as answer:
            data = json.loads(answer.read(1_000_000))
    except urllib.error.HTTPError as error:
        known = {401: "It does not know this key.", 403: "This key is not allowed to do that."}
        known[429] = "Too many requests. Try again in a minute."
        told = known.get(error.code) or _message_in(error)
        raise UsageError(f"The server answered {error.code}. {told}".strip()) from None
    except (OSError, ValueError):
        raise UsageError(f"There is no answer from {address}") from None
    if not isinstance(data, dict):
        raise UsageError(f"This is not the answer of Kashif: {address}")
    return data


def _message_in(error: urllib.error.HTTPError) -> str:
    try:
        return _visible(str(json.loads(error.read(10_000))["error"]["message"]))[:200]
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def _repository_name(target: str) -> str:
    """Owner and name from the address of "origin". A login in that address is never sent."""
    folder = target if os.path.isdir(target) else os.path.dirname(os.path.abspath(target))
    address = os.fsdecode(_git(folder, "config", "--get", "remote.origin.url") or b"").strip()
    short = re.match(r"[\w.-]+@[\w.-]+:(.+)", address)  # git@github.com:owner/name.git
    path = short.group(1) if short else ""
    if "://" in address:
        path = urllib.parse.urlsplit(address).path
    name = path.strip("/")
    if name.endswith(".git"):
        name = name[:-4]
    return (name or os.path.basename(_top_of(folder) or os.path.abspath(folder)) or "code")[-160:]


def _upload(found: list[Located], target: str, server: str, key: str) -> str:
    if not re.fullmatch(r"kashif_[\w-]{8,200}", key, re.ASCII):
        raise UsageError("An upload needs a key of Kashif in --key or in KASHIF_KEY.")
    config = _call(f"{server}/api/cli/config", key)
    try:
        secret = bytes.fromhex(config["fingerprintKey"])
    except (KeyError, TypeError, ValueError):
        secret = b""
    if len(secret) < 16:  # fingerprints without a good key could be guessed
        raise UsageError(f"This is not the answer of Kashif: {server}")
    repository = str(config.get("repository") or _repository_name(target))
    rows = [
        {**_without_secret(item), "fingerprint": fingerprint(item.finding.identity, secret)}
        for item in found
    ]
    new = 0
    for first in range(0, max(1, len(rows)), _BATCH):
        body = {"repository": repository, "findings": rows[first : first + _BATCH]}
        new += int(_call(f"{server}/api/findings", key, body).get("new") or 0)
    return f"Sent {_count(len(rows), 'finding')} of {_visible(repository)}, {new} of them new."


def _install_hook(folder: str) -> str:
    """The hook of git that runs before every commit. A hook of somebody else is never replaced."""
    _need_git(folder)
    hooks = os.fsdecode(_git(folder, "rev-parse", "--git-path", "hooks") or b"").strip()
    path = os.path.normpath(os.path.join(folder, hooks, "pre-commit"))
    python, script = (
        shlex.quote(os.path.abspath(name).replace(os.sep, "/"))
        for name in (sys.executable, __file__)
    )
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as file:
            if "Installed by Kashif" not in file.read():
                raise UsageError(
                    f"There is a hook already: {path}\n"
                    f"Add this line to it: {python} {script} scan --staged --quiet || exit 1"
                )
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as file:
        file.write(_HOOK.format(python=python, script=script))
    os.chmod(path, 0o755)  # noqa: S103
    return f"Every commit is checked from now on: {path}"


def _scan(options: argparse.Namespace) -> int:
    target = options.path
    if not os.path.exists(target):
        raise UsageError(f"There is no file or folder {target}")
    server = _server(options.upload) if options.upload else ""
    if options.history:
        found, read = _scan_history(target)
    elif options.staged:
        found, read = _scan_staged(target)
    else:
        found, read = _scan_files(target)
    shown = [item for item in found if item.finding.probability >= options.min]
    if options.format == "json":
        print(_json_report(shown, read))
    else:
        paint = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        if os.name == "nt":  # an old Windows console would print the color codes
            paint = paint and bool({"WT_SESSION", "TERM", "TERM_PROGRAM"} & set(os.environ))
        if shown:
            print(_text_report(shown, paint))
        if not options.quiet:
            print(_summary(shown, read))
    if options.staged and shown:
        _say("Kashif stopped this commit. To commit anyway: git commit --no-verify")
    if server:
        # The unsure ones are sent as well: the server keeps a list for people to look at.
        unsure = min(REVIEW, options.min)
        sent = [item for item in found if item.finding.probability >= unsure]
        told = _upload(sent, target, server, options.key or os.environ.get("KASHIF_KEY", ""))
        if not options.quiet:
            _say(told)
    return 1 if shown else 0


def _share(text: str) -> float:
    if not re.fullmatch(r"0?\.[0-9]+|0|1(?:\.0+)?", text):
        raise argparse.ArgumentTypeError("a number from 0 to 1 is needed")
    return float(text)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kashif.py",
        description="Find secrets that leaked into code.",
        epilog="Exit code: 0 nothing found, 1 leaked secrets found, 2 the command did not work.",
    )
    parser.add_argument("--version", action="version", version=f"kashif {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    scan = commands.add_parser("scan", help="look for leaked secrets", epilog=parser.epilog)
    scan.add_argument("path", nargs="?", default=".", metavar="PATH", help="a folder or a file")
    what = scan.add_mutually_exclusive_group()
    what.add_argument(
        "--history", action="store_true", help="read every commit, also what was deleted later"
    )
    what.add_argument(
        "--staged", action="store_true", help="read only what the next commit adds (for a hook)"
    )
    scan.add_argument("--format", choices=("text", "json"), default="text", help="default: text")
    scan.add_argument(
        "--min",
        type=_share,
        default=LEAK,
        metavar="SHARE",
        help="show findings from this probability on, 0 to 1 (default: 0.5)",
    )
    scan.add_argument("--quiet", action="store_true", help="print findings only, no summary")
    scan.add_argument(
        "--upload", metavar="URL", help="send masked findings to a Kashif server, never a secret"
    )
    scan.add_argument(
        "--key", metavar="KEY", help="key for the upload, better in the variable KASHIF_KEY"
    )
    commands.add_parser(
        "install-hook", help="check every commit of this repository before it is made"
    )
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):  # Windows still has pipes with 256 letters
            stream.reconfigure(encoding="utf-8", errors="replace")
    options = _parser().parse_args(arguments)
    try:
        if options.command == "install-hook":
            print(_install_hook("."))
            return 0
        return _scan(options)
    except UsageError as problem:
        _say(f"kashif: {problem}")
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
