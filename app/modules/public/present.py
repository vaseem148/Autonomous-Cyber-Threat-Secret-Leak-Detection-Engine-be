"""Findings as the website shows them: keys turned into sentences of both languages."""

from collections.abc import Iterable, Mapping
from typing import Any, Literal

from app.core.schemas import Text
from app.modules.public.schemas import FactOut, ReasonOut, ScanFinding
from app.scanner.kashif import RULES, Finding
from app.scanner.texts import FACT_TEXT, LAYER_TEXT, REASON_TEXT, RULE_TEXT

BAD_FACTS = {
    ("checksum", "valid"),
    ("stripe_mode", "live"),
    ("host_scope", "external"),
    ("environment", "production"),
    ("key_encrypted", "no"),
    ("has_secret_half", "yes"),
}
GOOD_FACTS = {
    ("checksum", "invalid"),
    ("stripe_mode", "test"),
    ("host_scope", "local"),
    ("environment", "test"),
    ("key_encrypted", "yes"),
    ("has_secret_half", "no"),
}


def both(pair: tuple[str, str]) -> Text:
    return Text(en=pair[0], ar=pair[1])


def rule_name(rule: str) -> Text:
    return both(RULE_TEXT[rule]) if rule in RULE_TEXT else Text(en=rule, ar=rule)


def provider_of(rule: str) -> str:
    return RULES[rule].provider if rule in RULES else "?"


def reasons_out(reasons: Iterable[Mapping[str, Any]]) -> list[ReasonOut]:
    out = []
    for reason in reasons:
        key, weight = str(reason["key"]), float(reason["weight"])
        if key in REASON_TEXT:
            text = REASON_TEXT[key][0] if weight > 0 else REASON_TEXT[key][1]
            out.append(ReasonOut(text=both(text), weight=round(weight, 2)))
    return out


def facts_out(facts: Mapping[str, str]) -> list[FactOut]:
    out = []
    for key, value in facts.items():
        if key not in FACT_TEXT:
            continue
        tone: Literal["good", "bad", "plain"] = "plain"
        if (key, value) in BAD_FACTS:
            tone = "bad"
        elif (key, value) in GOOD_FACTS:
            tone = "good"
        out.append(FactOut(label=both(FACT_TEXT[key]), value=str(value)[:120], tone=tone))
    return out


def layers_out(layers: Iterable[str]) -> list[Text]:
    return [both(LAYER_TEXT[layer]) for layer in layers if layer in LAYER_TEXT]


def chance(probability: float) -> float:
    """A judgement is never certain, and rounding must not say that it is."""
    return min(0.9999, max(0.0001, round(probability, 4)))


def finding_out(finding: Finding) -> ScanFinding:
    return ScanFinding(
        rule=finding.rule,
        name=rule_name(finding.rule),
        provider=provider_of(finding.rule),
        mask=finding.mask,
        line=finding.line,
        column=finding.column,
        length=finding.length,
        layers=layers_out(finding.layers),
        facts=facts_out(finding.facts),
        probability=chance(finding.probability),
        verdict=finding.verdict,  # type: ignore[arg-type]
        reasons=reasons_out({"key": r.key, "weight": r.weight} for r in finding.reasons),
        regex_hit=finding.regex_hit,
        entropy_hit=finding.entropy_hit,
    )
