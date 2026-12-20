"""How often was Kashif right? Only the simulated company can tell, because it knows the truth.

Three things are graded, each against what is common today: the scanner against pattern lists, the
alarms against two simple rules, the decisions against two habits."""

import math
import statistics
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.core.schemas import Text
from app.engine.evidence import HOURS_PER_MONTH
from app.modules.accuracy.schemas import (
    AccuracyOut,
    AlarmMethod,
    AlarmReport,
    CurveAt,
    DecisionMethod,
    DecisionReport,
    HardCase,
    OpenTime,
    ScannerMethod,
    ScannerReport,
    TheftOut,
)
from app.modules.incidents.models import Incident, IncidentEvent
from app.modules.incidents.policy import policy_of
from app.modules.leaks.models import Commit, Secret
from app.modules.public.present import rule_name
from app.modules.threats.models import Actor, Credential
from app.modules.threats.service import hour_of
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace
from app.services import Services
from app.sim.models import SimState
from app.sim.world import World

THRESHOLDS = [round(0.05 * i, 2) for i in range(1, 20)]
MAX_POINTS = 400
NAMES: dict[str, Text] = {
    "patterns": Text(en="A list of patterns", ar="قائمة أنماط"),
    "entropy": Text(en="Patterns with an entropy limit", ar="أنماط مع حد للعشوائية"),
    "kashif": Text(en="Kashif", ar="كاشف"),
    "new_network": Text(en="Alarm on every new network", ar="إنذار عند كل شبكة جديدة"),
    "volume": Text(en="Alarm on unusual volume", ar="إنذار عند حجم غير معتاد"),
    "at_once": Text(en="Revoke everything at once", ar="إلغاء كل شيء فورا"),
    "ticket": Text(en="Open a ticket, done after 5 days", ar="فتح تذكرة تنجز بعد 5 أيام"),
}
# More calls than usual: above the mean of the last two weeks plus three standard deviations.
VOLUME_RULE = text("""
    WITH per_hour AS (
        SELECT u.credential_id, u.hour, sum(u.calls) AS calls
          FROM usage_hourly u JOIN credentials c ON c.id = u.credential_id
         WHERE c.workspace_id = :ws AND u.hour >= :warmup
         GROUP BY 1, 2
    ), usual AS (
        SELECT *, avg(calls) OVER past AS mean, stddev_samp(calls) OVER past AS spread,
               count(*) OVER past AS known
          FROM per_hour
        WINDOW past AS (PARTITION BY credential_id ORDER BY hour
                        ROWS BETWEEN 336 PRECEDING AND 1 PRECEDING)
    ), marked AS (
        SELECT credential_id, hour, known >= 100 AND calls > mean + 3 * spread AS loud FROM usual
    ), edges AS (
        SELECT credential_id, hour, loud,
               lag(loud, 1, false) OVER (PARTITION BY credential_id ORDER BY hour) AS before
          FROM marked
    )
    SELECT credential_id, hour FROM edges WHERE loud AND NOT before AND hour >= :since""")


@dataclass(frozen=True)
class Theft:
    """A thief who had a living key while Kashif was watching."""

    credential_id: uuid.UUID
    name: str
    actor: str
    start: datetime
    end: datetime  # when the key died, or now


def _share(part: int, whole: int) -> float:
    return round(part / whole, 4) if whole else 1.0


def _scanner(secrets: Sequence[Secret], missed: int, commits: int, limit: float) -> ScannerReport:
    real = sum(1 for s in secrets if s.truth)

    def method(key: str, flagged: list[bool]) -> ScannerMethod:
        hits = sum(1 for s, f in zip(secrets, flagged, strict=True) if f and s.truth)
        false = sum(1 for s, f in zip(secrets, flagged, strict=True) if f and not s.truth)
        return ScannerMethod(
            key=key,
            name=NAMES[key],
            precision=_share(hits, hits + false),
            recall=_share(hits, real + missed),
            false_alarms=false,
            missed=real + missed - hits,
        )

    curve = []
    for threshold in THRESHOLDS:
        point = method("kashif", [s.probability >= threshold for s in secrets])
        curve.append(CurveAt(threshold=threshold, precision=point.precision, recall=point.recall))
    wrong = [s for s in secrets if (s.probability >= limit) != bool(s.truth)]
    wrong.sort(key=lambda s: -abs(s.probability - float(bool(s.truth))))
    return ScannerReport(
        real=real + missed,
        lookalikes=len(secrets) - real,
        commits=commits,
        threshold=limit,
        methods=[
            method("patterns", [s.regex_hit for s in secrets]),
            method("entropy", [s.entropy_hit for s in secrets]),
            method("kashif", [s.probability >= limit for s in secrets]),
        ],
        curve=curve,
        mistakes=[
            HardCase(
                secret_id=s.id,
                name=rule_name(s.rule),
                mask=s.mask,
                path=s.path,
                probability=round(s.probability, 3),
                real=bool(s.truth),
            )
            for s in wrong[:8]
        ],
    )


def _thefts(
    world: World, state: SimState, keys: Sequence[Credential], since: datetime, now: datetime
) -> list[Theft]:
    by_key = {c.key: c for c in keys}
    out = []
    for theft in world.story["thefts"]:
        start = state.start_at + timedelta(hours=float(theft["start"]))
        died = world.died(theft["key"], world.stolen(theft))
        last = min(died, float(theft["end"]))
        end = min(now, state.start_at + timedelta(hours=min(last, 1e6)))
        if start < now and end > max(start, since):
            credential = by_key[theft["key"]]
            out.append(Theft(credential.id, credential.name, theft["who"]["key"], start, end))
    return out


def _alarm_method(
    key: str, thefts: Sequence[Theft], caught: dict[str, float], false: int, months: float
) -> AlarmMethod:
    return AlarmMethod(
        key=key,
        name=NAMES[key],
        false_alarms_per_month=round(false / months, 2),
        caught=len(caught),
        missed=len(thefts) - len(caught),
        median_hours=round(statistics.median(caught.values()), 2) if caught else None,
    )


async def _alarms(
    session: AsyncSession, ws: Workspace, state: SimState, since: datetime, now: datetime
) -> AlarmReport:
    keys = (await session.scalars(select(Credential).where(Credential.workspace_id == ws.id))).all()
    actors = {
        a.id: a for a in await session.scalars(select(Actor).where(Actor.workspace_id == ws.id))
    }
    thefts = _thefts(World(state.seed, state.story), state, keys, since, now)
    months = max((now - since).total_seconds() / 3600 / HOURS_PER_MONTH, 0.05)

    raised = await session.execute(
        select(IncidentEvent.at, IncidentEvent.data["actorId"].as_string())
        .join(Incident, Incident.id == IncidentEvent.incident_id)
        .where(Incident.workspace_id == ws.id, IncidentEvent.kind == "alarm")
        .order_by(IncidentEvent.at)
    )
    first: dict[tuple[uuid.UUID, str], datetime] = {}
    false = 0
    for at, actor_id in raised:
        actor = actors.get(uuid.UUID(actor_id))
        if actor is None:
            continue
        if actor.truth:
            first.setdefault((actor.credential_id, actor.key), at)
        else:
            false += 1

    def hours(theft: Theft, at: datetime) -> float:
        return max((at - theft.start).total_seconds() / 3600, 0.0)

    cases, counted, kashif = [], [], {}
    for theft in sorted(thefts, key=lambda t: t.start, reverse=True):
        at = first.get((theft.credential_id, theft.actor))
        by_leak = at is None and theft.end < now  # the key was replaced before an alarm was needed
        if at is not None:
            kashif[theft.actor] = hours(theft, at)
        if not by_leak:
            counted.append(theft)
        caught_at = at or (theft.end if by_leak else None)
        cases.append(
            TheftOut(
                credential=theft.name,
                started_at=theft.start,
                caught_at=caught_at,
                hours=round(hours(theft, caught_at), 2) if caught_at else None,
                by_leak=by_leak,
            )
        )

    arrived = {  # both read the same log, hour by hour, so this rule is never later than Kashif
        t.actor: min(
            hours(t, hour_of(a.first_seen_at) + timedelta(hours=1)),
            kashif.get(t.actor, math.inf),
        )
        for t in counted
        for a in actors.values()
        if a.credential_id == t.credential_id and a.key == t.actor
    }
    newcomers = sum(
        1
        for a in actors.values()
        if a.kind != "service" and not a.truth and a.first_seen_at >= since
    )
    volume, noise = await _volume(session, ws, counted, since)
    return AlarmReport(
        key_hours=round((now - since).total_seconds() / 3600) * len(keys),
        months=round(months, 2),
        promised_per_month=policy_of(ws).false_alarms_per_month,
        thefts=len(counted),
        methods=[
            _alarm_method("new_network", counted, arrived, newcomers, months),
            _alarm_method("volume", counted, volume, noise, months),
            _alarm_method("kashif", counted, kashif, false, months),
        ],
        cases=cases,
    )


async def _volume(
    session: AsyncSession, ws: Workspace, thefts: Sequence[Theft], since: datetime
) -> tuple[dict[str, float], int]:
    """Which thefts the volume rule would have found, after how many hours, and its false alarms."""
    caught: dict[str, float] = {}
    false = 0
    rows = await session.execute(
        VOLUME_RULE, {"ws": ws.id, "since": since, "warmup": since - timedelta(days=14)}
    )
    for credential_id, hour in sorted(rows, key=lambda r: r[1]):
        end = hour + timedelta(hours=1)
        guilty = [
            t
            for t in thefts
            if t.credential_id == credential_id and t.start < end and hour <= t.end
        ]
        if not guilty:
            false += 1
        for theft in guilty:
            after = max((end - theft.start).total_seconds() / 3600, 0.0)
            caught.setdefault(theft.actor, after)
    return caught, false


async def _decisions(session: AsyncSession, ws: Workspace) -> DecisionReport:
    outcomes = [
        o
        for o in await session.scalars(
            select(Incident.outcome).where(Incident.workspace_id == ws.id)
        )
        if "ticket" in o and not o.get("visitor")
    ]
    methods = []
    for key in ("at_once", "ticket", "kashif"):
        downtime = sum(float(o[key][0]) for o in outcomes)
        theft = sum(float(o[key][1]) for o in outcomes)
        methods.append(
            DecisionMethod(
                key=key,
                name=NAMES[key],
                downtime=round(downtime),
                theft=round(theft),
                total=round(downtime + theft),
            )
        )
    return DecisionReport(cases=len(outcomes), methods=methods)


async def graded(services: Services, session: AsyncSession, ws: Workspace) -> AccuracyOut:
    """The report takes about a second, so it is made once for every hour of the demo's clock."""
    hour = workspace_now(ws).replace(minute=0, second=0, microsecond=0)
    mark = (hour, policy_of(ws).leak_threshold)
    async with services.grading:
        kept = services.grades.get(ws.id)
        if kept is None or kept[0] != mark:
            kept = (mark, await grade(session, ws))
            services.grades[ws.id] = kept
    report: AccuracyOut = kept[1]
    return report


async def grade(session: AsyncSession, ws: Workspace) -> AccuracyOut:
    state = await session.get(SimState, ws.id)
    if state is None or ws.installed_at is None:
        raise AppError("NOT_A_DEMO", "Only the demo company knows the truth to be graded", 409)
    now, since = workspace_now(ws), ws.installed_at
    secrets = (
        await session.scalars(
            select(Secret)
            .where(Secret.workspace_id == ws.id, Secret.truth.is_not(None))
            .order_by(Secret.leaked_at)
        )
    ).all()
    commits = await session.scalar(
        select(func.count()).select_from(Commit).where(Commit.workspace_id == ws.id)
    )
    leaks = [s for s in secrets if s.truth and s.verdict == "leak"]
    return AccuracyOut(
        since=state.start_at,
        until=now,
        scanner=_scanner(
            secrets,
            int(state.story["tally"].get("missed", 0)),
            commits or 0,
            policy_of(ws).leak_threshold,
        ),
        alarms=await _alarms(session, ws, state, since, now),
        decisions=await _decisions(session, ws),
        open_times=[
            OpenTime(
                secret_id=s.id,
                leaked_at=s.leaked_at,
                hours=round(((s.closed_at or now) - s.leaked_at).total_seconds() / 3600, 1),
                is_public=s.is_public,
                before=s.leaked_at < since,
                still_open=s.closed_at is None,
            )
            for s in leaks[-MAX_POINTS:]
        ],
    )
