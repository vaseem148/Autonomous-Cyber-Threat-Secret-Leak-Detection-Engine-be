"""Keys and who uses them, as the website shows them."""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import Conflict
from app.core.schemas import Text
from app.engine.evidence import Evidence, new_entry, new_state
from app.modules.audit.service import record
from app.modules.incidents.desk import Desk
from app.modules.incidents.models import Incident
from app.modules.leaks.models import Secret
from app.modules.public.present import rule_name
from app.modules.threats.models import Actor, Credential, WatchHour
from app.modules.threats.schemas import (
    ActorOut,
    CredentialDetail,
    CredentialRow,
    EvidencePoint,
    UsagePoint,
)
from app.modules.threats.surroundings import opens_out
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace

SPARK_HOURS = 24
DETAIL_DAYS = 7
MAX_ACTORS = 30
HIS_WORD = 6.0  # a person who says "this is a stranger" counts like odds of a million to one
NETWORK_KINDS: dict[str, Text] = {
    "cloud": Text(en="Cloud", ar="سحابة"),
    "office": Text(en="Office", ar="مكتب"),
    "home": Text(en="Home", ar="منزل"),
    "hosting": Text(en="Rented server", ar="خادم مستأجر"),
    "hidden": Text(en="Hidden (VPN or Tor)", ar="مخفي (VPN أو Tor)"),
}
SPARKS = text("""
    SELECT u.credential_id, u.hour, a.standing = 'ours' AS ours, sum(u.calls) AS calls
      FROM usage_hourly u JOIN actors a ON a.id = u.actor_id
     WHERE u.credential_id = ANY(CAST(:ids AS uuid[])) AND u.hour >= :first
     GROUP BY 1, 2, 3""")
USAGE = text("""
    SELECT u.hour,
           coalesce(sum(u.calls) FILTER (WHERE a.standing = 'ours'), 0) AS ours,
           coalesce(sum(u.calls) FILTER (WHERE a.standing <> 'ours'), 0) AS unknown,
           sum(u.denied) AS denied
      FROM usage_hourly u JOIN actors a ON a.id = u.actor_id
     WHERE u.credential_id = :id AND u.hour >= :first
     GROUP BY u.hour""")
PER_ACTOR = text("""
    SELECT actor_id, sum(calls) AS calls, sum(denied) AS denied FROM usage_hourly
     WHERE credential_id = :id AND hour >= :first GROUP BY actor_id""")


def hour_of(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


async def credential_rows(
    session: AsyncSession, ws: Workspace, ids: Sequence[uuid.UUID] | None = None
) -> list[CredentialRow]:
    stmt = select(Credential).where(Credential.workspace_id == ws.id)
    if ids is not None:
        stmt = stmt.where(Credential.id.in_(ids))
    credentials = (await session.scalars(stmt.order_by(Credential.team, Credential.name))).all()
    if not credentials:
        return []
    found = [c.id for c in credentials]
    first = hour_of(workspace_now(ws)) - timedelta(hours=SPARK_HOURS - 1)
    sparks: dict[tuple[uuid.UUID, bool], list[int]] = defaultdict(lambda: [0] * SPARK_HOURS)
    for row in await session.execute(SPARKS, {"ids": found, "first": first}):
        place = int((row.hour - first).total_seconds() // 3600)
        if 0 <= place < SPARK_HOURS:
            sparks[(row.credential_id, row.ours)][place] += int(row.calls)
    leaked = set(
        await session.scalars(
            select(Secret.credential_id).where(
                Secret.credential_id.in_(found),
                Secret.verdict == "leak",
                Secret.status.in_(("open", "rotating")),
            )
        )
    )
    cases = {
        row.credential_id: row
        for row in await session.execute(
            select(Incident.credential_id, Incident.id, Incident.number).where(
                Incident.credential_id.in_(found), Incident.status != "closed"
            )
        )
    }
    return [
        CredentialRow(
            id=c.id,
            key=c.key,
            name=c.name,
            rule=c.rule,
            rule_name=rule_name(c.rule),
            provider=c.provider,
            mask=c.mask,
            team=c.team,
            environment=c.environment,
            status=c.status,  # type: ignore[arg-type]
            log_odds=round(c.log_odds, 2),
            calls=sparks[(c.id, True)],
            strangers=sparks[(c.id, False)],
            leaked=c.id in leaked,
            case_id=cases[c.id].id if c.id in cases else None,
            case_number=cases[c.id].number if c.id in cases else None,
        )
        for c in credentials
    ]


async def _actors(session: AsyncSession, credential: Credential, now: datetime) -> list[ActorOut]:
    numbers = {
        row.actor_id: row
        for row in await session.execute(
            PER_ACTOR, {"id": credential.id, "first": now - timedelta(days=7)}
        )
    }
    rows = await session.scalars(
        select(Actor)
        .where(Actor.credential_id == credential.id)
        .order_by(
            func.array_position(["stranger", "watched", "ours"], Actor.standing),
            Actor.last_seen_at.desc(),
            Actor.name,
        )
        .limit(MAX_ACTORS)
    )
    return [
        ActorOut(
            id=a.id,
            name=a.name,
            kind=a.kind,  # type: ignore[arg-type]
            network=a.network,
            network_kind=NETWORK_KINDS[a.network_kind],
            country=a.country,
            agent=a.agent,
            first_seen_at=a.first_seen_at,
            last_seen_at=a.last_seen_at,
            standing=a.standing,  # type: ignore[arg-type]
            trusted_by=a.trusted_by,
            calls=int(numbers[a.id].calls) if a.id in numbers else 0,
            denied=int(numbers[a.id].denied) if a.id in numbers else 0,
        )
        for a in rows
    ]


async def credential_detail(
    session: AsyncSession, settings: Settings, ws: Workspace, credential: Credential
) -> CredentialDetail:
    now = workspace_now(ws)
    hours = DETAIL_DAYS * 24
    first = hour_of(now) - timedelta(hours=hours - 1)
    used = {
        row.hour: row for row in await session.execute(USAGE, {"id": credential.id, "first": first})
    }
    marks = {
        mark.hour: mark
        for mark in await session.scalars(
            select(WatchHour).where(
                WatchHour.credential_id == credential.id, WatchHour.hour >= first
            )
        )
    }
    usage, evidence = [], []
    for hour in (first + timedelta(hours=i) for i in range(hours)):
        row, mark = used.get(hour), marks.get(hour)
        usage.append(
            UsagePoint(
                hour=hour,
                ours=int(row.ours) if row else 0,
                unknown=int(row.unknown) if row else 0,
                denied=int(row.denied) if row else 0,
            )
        )
        evidence.append(
            EvidencePoint(
                hour=hour,
                log_odds=round(mark.log_odds, 3) if mark else 0,
                network=round(mark.network, 3) if mark else 0,
                probing=round(mark.probing, 3) if mark else 0,
                refused=round(mark.refused, 3) if mark else 0,
                volume=round(mark.volume, 3) if mark else 0,
            )
        )
    desk = await Desk.open(session, ws, settings, reading=True)
    plan, _, _ = await desk.plan(credential, now)
    (row_out,) = await credential_rows(session, ws, [credential.id])
    return CredentialDetail(
        **dict(row_out),
        generation=credential.generation,
        rotated_at=credential.rotated_at,
        can_overlap=credential.can_overlap,
        actors=await _actors(session, credential, now),
        usage=usage,
        evidence=evidence,
        alarm_line=round(desk.line(), 3),
        stranger_probability=plan.stranger_probability,
        opens=opens_out(desk.around(credential, now), credential.name),
        plan=plan,
    )


async def set_standing(
    session: AsyncSession,
    settings: Settings,
    ws: Workspace,
    credential: Credential,
    actor: Actor,
    *,
    ours: bool,
    by: str,
) -> None:
    """A person knows better than the evidence, in both directions."""
    desk = await Desk.open(session, ws, settings)
    now, subject = workspace_now(ws), f"{actor.network}: {credential.name}"
    case = desk.case_of(credential=credential)
    if ours:
        if actor.standing == "ours":
            return
        desk.trust(case, credential, actor, by, now)
        await record(session, ws, by, "user.trusted", subject, at=now)
        left = any(a.standing == "stranger" for a in desk.users(credential))
        if case is not None and not left:
            case.alarm_at = None
            if case.kind == "stranger":
                await desk.close(case, "false_alarm", by, now)
            else:
                await desk.propose(case, now)
    else:
        if actor.standing == "stranger":
            return
        if actor.kind == "service" and ws.is_simulated:
            raise Conflict("OUR_SERVICE", "This is one of the company's own services.")
        state = credential.watch or new_state()
        credential.watch = {
            **state,
            "watched": {**state["watched"], actor.key: new_entry(HIS_WORD)},
        }
        credential.log_odds = HIS_WORD
        await record(session, ws, by, "user.distrusted", subject, at=now)
        await desk.alarm(credential, actor, Evidence(network=HIS_WORD), now, said_by=by)
    await desk.finish()
