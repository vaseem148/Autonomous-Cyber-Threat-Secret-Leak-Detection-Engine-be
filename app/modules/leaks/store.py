"""Findings on their way into the database. The raw secret stays behind: what arrives here is a
mask, a fingerprint and the place."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select

from app.modules.incidents.desk import Desk
from app.modules.leaks.models import Occurrence, Repo, Secret
from app.modules.public.present import provider_of
from app.scanner.kashif import Finding, fingerprint, redact

EXCERPT_LINES = 3


@dataclass(frozen=True)
class Found:
    rule: str
    mask: str
    fingerprint: str
    path: str
    line: int
    sha: str
    author: str
    at: datetime
    probability: float
    verdict: str
    still_there: bool = True
    reasons: list[dict[str, float | str]] = field(default_factory=list)
    facts: dict[str, str] = field(default_factory=dict)
    layers: list[str] = field(default_factory=list)
    excerpt: str | None = None
    regex_hit: bool = True
    entropy_hit: bool = True
    truth: bool | None = None


def excerpt(text: str, findings: list[Finding], line: int) -> str:
    """The lines around a finding. Every secret in the text is masked first, not only this one."""
    lines = redact(text, findings).split("\n")
    first = max(0, line - 1 - EXCERPT_LINES)
    return "\n".join(part[:160] for part in lines[first : line + EXCERPT_LINES])[:2000]


def from_scan(
    finding: Finding,
    findings: list[Finding],
    text: str,
    key: bytes,
    *,
    path: str,
    sha: str,
    author: str,
    at: datetime,
    still_there: bool = True,
    truth: bool | None = None,
) -> Found:
    return Found(
        rule=finding.rule,
        mask=finding.mask,
        fingerprint=fingerprint(finding.identity, key),
        path=path[:300],
        line=finding.line,
        sha=sha,
        author=author,
        at=at,
        probability=finding.probability,
        verdict=finding.verdict,
        still_there=still_there,
        reasons=[{"key": r.key, "weight": round(r.weight, 3)} for r in finding.reasons],
        facts=dict(finding.facts),
        layers=list(finding.layers),
        excerpt=excerpt(text, findings, finding.line),
        regex_hit=finding.regex_hit,
        entropy_hit=finding.entropy_hit,
        truth=truth,
    )


async def repo_named(desk: Desk, name: str, *, is_public: bool = False) -> Repo:
    repo = desk.repos.get(name)
    if repo is None:
        repo = Repo(id=uuid.uuid4(), workspace_id=desk.ws.id, name=name, is_public=is_public)
        desk.session.add(repo)
        desk.repos[name] = repo
        await desk.session.flush()
    return repo


def verdict_for(desk: Desk, probability: float, verdict: str) -> str:
    """The limit from which a finding opens a case belongs to the policy of the workspace."""
    if probability >= desk.policy.leak_threshold:
        return "leak"
    return "review" if verdict == "leak" else verdict


async def store(desk: Desk, repo: Repo, found: Found, now: datetime, *, cases: bool = True) -> bool:
    """Keep a finding, and open a case when it counts as real. Returns whether it is new."""
    session = desk.session
    secret = await session.scalar(
        select(Secret).where(
            Secret.workspace_id == desk.ws.id, Secret.fingerprint == found.fingerprint
        )
    )
    verdict = verdict_for(desk, found.probability, found.verdict)
    credential = desk.by_fingerprint.get(found.fingerprint)
    new = secret is None
    if secret is None:
        secret = Secret(
            id=uuid.uuid4(),
            workspace_id=desk.ws.id,
            fingerprint=found.fingerprint,
            rule=found.rule,
            provider=provider_of(found.rule),
            mask=found.mask,
            probability=found.probability,
            verdict=verdict,
            status="open" if verdict != "ignored" else "ignored",
            reasons=found.reasons,
            facts=found.facts,
            layers=found.layers,
            repo_id=repo.id,
            path=found.path,
            author=found.author,
            is_public=repo.is_public,
            leaked_at=min(found.at, now),
            found_at=now,
            credential_id=credential.id if credential else None,
            regex_hit=found.regex_hit,
            entropy_hit=found.entropy_hit,
            truth=found.truth,
        )
        session.add(secret)
        await session.flush()
    else:
        known = await session.scalar(
            select(Occurrence.id).where(
                Occurrence.secret_id == secret.id,
                Occurrence.repo_id == repo.id,
                Occurrence.path == found.path,
                Occurrence.line == found.line,
                Occurrence.sha == found.sha,
            )
        )
        if known is not None:
            return False
        secret.is_public = secret.is_public or repo.is_public
        secret.leaked_at = min(secret.leaked_at, found.at)
        if found.probability > secret.probability and secret.status in ("open", "ignored"):
            secret.probability, secret.reasons = found.probability, found.reasons
            if secret.verdict != "leak":
                secret.verdict = verdict
                secret.status = "open" if verdict != "ignored" else "ignored"
    place = Occurrence(
        id=uuid.uuid4(),
        secret_id=secret.id,
        repo_id=repo.id,
        path=found.path,
        line=found.line,
        sha=found.sha,
        author=found.author,
        at=found.at,
        still_there=found.still_there,
        excerpt=found.excerpt,
    )
    session.add(place)
    if cases and secret.verdict == "leak" and secret.status in ("open", "rotating"):
        await session.flush()
        await desk.leak_found(secret, place, repo, now)
    return new
