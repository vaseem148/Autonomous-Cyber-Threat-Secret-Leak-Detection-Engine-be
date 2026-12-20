"""What programs of a company send in: findings of the command line tool, and hourly usage.

The tool never sends a secret. It sends a fingerprint made with the key of the workspace, so the
same secret is recognised in code and in logs without anybody knowing it."""

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import AppError
from app.core.timeutil import utcnow
from app.engine.evidence import new_state
from app.modules.incidents.desk import Desk
from app.modules.incidents.models import Incident
from app.modules.keys.models import ApiKey
from app.modules.leaks.models import Secret
from app.modules.leaks.store import Found, repo_named, store
from app.modules.public.present import provider_of
from app.modules.public.schemas import (
    CliConfigOut,
    FindingsIn,
    FindingsOut,
    UploadedFinding,
    UsageIn,
    UsageOut,
    UsageRow,
)
from app.modules.threats.models import Credential
from app.modules.threats.watch import Use, Watch
from app.modules.workspaces.models import Workspace
from app.modules.workspaces.service import fingerprint_key
from app.scanner.kashif import RULES, verdict_of
from app.services import Services

BAR = "•"  # stands for the hidden part of every mask
OLDEST = timedelta(days=90)


async def cli_config(session: AsyncSession, settings: Settings, key: ApiKey) -> CliConfigOut:
    ws = await session.get_one(Workspace, key.workspace_id)
    return CliConfigOut(fingerprint_key=fingerprint_key(ws, settings).hex())


def _found(item: UploadedFinding, now: datetime) -> Found:
    if item.rule not in RULES:
        raise AppError("UNKNOWN_RULE", f"There is no rule “{item.rule}”. Update the tool.", 422)
    if BAR not in item.mask:  # somebody sent the secret itself: refuse, and keep nothing
        raise AppError("NOT_MASKED", "Send masks only, never the secret itself.", 422)
    at = item.committed_at or now
    return Found(
        rule=item.rule,
        mask=item.mask,
        fingerprint=item.fingerprint,
        path=item.path,
        line=item.line,
        sha=item.commit or "",
        author=item.author or "unknown",
        at=at if at.tzinfo else at.replace(tzinfo=UTC),
        probability=item.probability,
        verdict=verdict_of(item.probability),
        still_there=item.still_there,
        reasons=[r.model_dump() for r in item.reasons],
        facts={k[:40]: v[:120] for k, v in item.facts.items()},
        layers=item.layers,
    )


async def store_findings(services: Services, key: ApiKey, data: FindingsIn) -> FindingsOut:
    async with services.db.session() as session, session.begin():
        ws = await session.get_one(Workspace, key.workspace_id)
        desk = await Desk.open(session, ws, services.settings)
        now, known = utcnow(), set(desk.cases)
        repo = await repo_named(desk, data.repository, is_public=data.is_public)
        repo.is_public = repo.is_public or data.is_public
        new = 0
        for item in data.findings:
            new += await store(desk, repo, _found(item, now), now)
        opened = sorted(c.number for c in desk.cases.values() if c.id not in known)
        await desk.finish()
        return FindingsOut(stored=len(data.findings), new=new, cases=opened)


async def _credential(desk: Desk, row: UsageRow) -> Credential:
    """The key with this fingerprint. Keys are added when a log mentions them for the first time."""
    credential = desk.by_fingerprint.get(row.fingerprint)
    if credential is not None:
        return credential
    if row.rule not in RULES:
        raise AppError("UNKNOWN_RULE", f"There is no rule “{row.rule}”.", 422)
    credential = Credential(
        id=uuid.uuid4(),
        workspace_id=desk.ws.id,
        key=row.fingerprint,
        name=row.name,
        rule=row.rule,
        provider=provider_of(row.rule),
        fingerprint=row.fingerprint,
        mask="",
        environment="production",
        can_overlap=True,
        generation=1,
        status="active",
        log_odds=0.0,
        watch=new_state(),
    )
    session = desk.session
    session.add(credential)
    desk.add_credential(credential)
    await session.flush()
    # It may have leaked before anybody sent its log.
    secret = await session.scalar(
        select(Secret).where(
            Secret.workspace_id == desk.ws.id, Secret.fingerprint == row.fingerprint
        )
    )
    if secret is not None:
        secret.credential_id, credential.mask = credential.id, secret.mask
        await session.execute(
            update(Incident)
            .where(Incident.secret_id == secret.id, Incident.status != "closed")
            .values(credential_id=credential.id)
        )
    return credential


def _hour(at: datetime) -> datetime:
    at = at if at.tzinfo else at.replace(tzinfo=UTC)
    return at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


async def store_usage(services: Services, key: ApiKey, data: UsageIn) -> UsageOut:
    """Every hour of a key is read once, in order. Sending it again changes nothing."""
    async with services.db.session() as session, session.begin():
        ws = await session.get_one(Workspace, key.workspace_id)
        desk = await Desk.open(session, ws, services.settings)
        watch, now = Watch(desk), utcnow()
        hours: dict[datetime, dict[tuple[uuid.UUID, str], Use]] = defaultdict(dict)
        for row in data.rows:
            hour = _hour(row.hour)
            if not now - OLDEST <= hour <= now:
                raise AppError("BAD_HOUR", "Hours must be in the past 90 days.", 422)
            credential = await _credential(desk, row)
            last = credential.watch.get("read_until")
            if last is not None and hour <= datetime.fromisoformat(last):
                continue
            hours[hour][(credential.id, row.actor)] = Use(
                credential=credential,
                actor=row.actor,
                name=row.actor,
                kind="service" if row.network_kind == "cloud" else "unknown",
                network=row.network or row.actor,
                network_kind=row.network_kind,
                country=row.country,
                agent=row.agent or "unknown",
                calls=row.calls,
                probes=min(row.probes, row.calls),
                denied=min(row.denied, row.calls),
                mb=row.mb,
            )
        stored, alarms = 0, []
        for hour in sorted(hours):
            uses = list(hours[hour].values())
            touched = list({use.credential.id: use.credential for use in uses}.values())
            raised = await watch.hour(hour, uses, touched)
            alarms += [c.id for c in raised]
            stored += len(uses)
            for credential in touched:
                credential.watch = {**credential.watch, "read_until": hour.isoformat()}
        await watch.flush()
        await desk.finish()
        return UsageOut(stored=stored, alarms=alarms)
