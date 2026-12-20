"""Cases, as the website shows them."""

import uuid
from collections.abc import Sequence

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.schemas import Text
from app.modules.decoys.models import Decoy
from app.modules.incidents import summary, words
from app.modules.incidents.models import Action, Incident, IncidentEvent
from app.modules.incidents.schemas import (
    ActionOut,
    CaseCounts,
    CaseDetail,
    CaseRow,
    CasesOut,
    EventOut,
)
from app.modules.leaks.models import Repo, Secret
from app.modules.leaks.service import secret_rows
from app.modules.public.present import rule_name
from app.modules.threats.models import Credential
from app.modules.threats.schemas import PlanOut
from app.modules.threats.service import credential_rows
from app.modules.workspaces.models import Workspace

MAX_EVENTS = 300
VIEWS: dict[str, ColumnElement[bool] | None] = {
    "active": Incident.status != "closed",
    "waiting": Incident.status == "waiting",
    "closed": Incident.status == "closed",
    "all": None,
}


def plan_of(case: Incident) -> PlanOut | None:
    stored = {k: v for k, v in case.plan.items() if k != "hold"}
    return PlanOut.model_validate(stored) if stored else None


async def _highest_odds(session: AsyncSession, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, float]:
    """What the evidence said when the alarm was raised."""
    rows = await session.execute(
        select(IncidentEvent.incident_id, func.max(IncidentEvent.data["logOdds"].as_float()))
        .where(IncidentEvent.incident_id.in_(ids), IncidentEvent.kind == "alarm")
        .group_by(IncidentEvent.incident_id)
    )
    return dict(rows.all())


async def case_rows(session: AsyncSession, cases: Sequence[Incident]) -> list[CaseRow]:
    if not cases:
        return []
    ids = [c.id for c in cases]
    leaks = await session.execute(
        select(Secret, Repo.name)
        .join(Repo, Repo.id == Secret.repo_id)
        .where(Secret.id.in_({c.secret_id for c in cases if c.secret_id}))
    )
    secrets = {s.id: (s, name) for s, name in leaks}
    keys = await session.scalars(
        select(Credential).where(Credential.id.in_({c.credential_id for c in cases}))
    )
    credentials = {c.id: c for c in keys}
    baits = await session.execute(
        select(Decoy.id, Decoy.name).where(Decoy.id.in_({c.decoy_id for c in cases}))
    )
    decoys = dict(baits.all())
    actions: dict[uuid.UUID, list[Action]] = {}
    for action in await session.scalars(
        select(Action).where(Action.incident_id.in_(ids)).order_by(Action.proposed_at)
    ):
        actions.setdefault(action.incident_id, []).append(action)
    alarms = await _highest_odds(session, ids)

    out = []
    for c in cases:
        secret, repo = secrets.get(c.secret_id, (None, None)) if c.secret_id else (None, None)
        credential = credentials.get(c.credential_id) if c.credential_id else None
        name = Text(en="?", ar="؟")
        if c.decoy_id is not None:
            name = Text(en=decoys[c.decoy_id], ar=decoys[c.decoy_id])
        elif credential is not None:
            name = Text(en=credential.name, ar=credential.name)
        elif secret is not None:
            name = rule_name(secret.rule)
        mine = actions.get(c.id, [])
        waiting = next((a for a in mine if a.status == "proposed"), None)
        decided = next((a for a in reversed(mine) if a.decided_by), None)
        log_odds = alarms.get(c.id)
        if c.status != "closed" and credential is not None:
            log_odds = max(log_odds or 0.0, credential.log_odds)
        out.append(
            CaseRow(
                id=c.id,
                number=c.number,
                kind=c.kind,  # type: ignore[arg-type]
                severity=c.severity,  # type: ignore[arg-type]
                status=c.status,  # type: ignore[arg-type]
                title=words.title(c.kind, name, repo or "", credential is not None),
                opened_at=c.opened_at,
                alarm_at=c.alarm_at,
                closed_at=c.closed_at,
                mask=secret.mask if secret else credential.mask if credential else None,
                repository=repo,
                is_public=secret.is_public if secret else False,
                log_odds=round(log_odds, 2) if log_odds is not None else None,
                value_at_risk=c.plan.get("value_at_risk"),
                waiting_for=waiting.kind if waiting else None,  # type: ignore[arg-type]
                decided_by=decided.decided_by if decided else None,
            )
        )
    return out


async def list_cases(
    session: AsyncSession,
    ws: Workspace,
    *,
    status: str,
    kind: str | None,
    page: int,
    page_size: int,
) -> CasesOut:
    base = select(Incident).where(Incident.workspace_id == ws.id)
    if kind is not None:
        base = base.where(Incident.kind == kind)
    counted = await session.execute(
        base.with_only_columns(Incident.status, func.count()).group_by(Incident.status)
    )
    tally = dict(counted.all())
    where = VIEWS[status]
    stmt = base.where(where) if where is not None else base
    total = await session.scalar(stmt.with_only_columns(func.count()))
    rows = await session.scalars(
        stmt.order_by(
            Incident.status == "closed", Incident.opened_at.desc(), Incident.number.desc()
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return CasesOut(
        items=await case_rows(session, rows.all()),
        total=total or 0,
        page=page,
        page_size=page_size,
        counts=CaseCounts(**{k: tally.get(k, 0) for k in CaseCounts.model_fields}),
    )


async def events_of(session: AsyncSession, case: Incident) -> Sequence[IncidentEvent]:
    rows = await session.scalars(
        select(IncidentEvent)
        .where(IncidentEvent.incident_id == case.id)
        .order_by(IncidentEvent.at, IncidentEvent.id)
        .limit(MAX_EVENTS)
    )
    return rows.all()


def _action_out(action: Action) -> ActionOut:
    return ActionOut(
        id=action.id,
        kind=action.kind,  # type: ignore[arg-type]
        title=words.TITLES[action.kind],
        status=action.status,  # type: ignore[arg-type]
        proposed_at=action.proposed_at,
        decided_at=action.decided_at,
        decided_by=action.decided_by,
        due_at=action.due_at,
        done_at=action.done_at,
        why_ask=words.WHY_ASK.get(action.why_ask) if action.why_ask else None,
    )


async def case_detail(session: AsyncSession, ws: Workspace, case: Incident) -> CaseDetail:
    (row,) = await case_rows(session, [case])
    events = await events_of(session, case)
    actions = await session.scalars(
        select(Action)
        .where(Action.incident_id == case.id)
        .order_by(Action.proposed_at, Action.decided_at)
    )
    secret = await session.get(Secret, case.secret_id) if case.secret_id else None
    shown = await credential_rows(session, ws, [case.credential_id]) if case.credential_id else []
    return CaseDetail(
        **dict(row),
        events=[
            EventOut(
                id=e.id,
                at=e.at,
                kind=e.kind,
                by=e.by,
                text=Text(en=e.text_en, ar=e.text_ar),
                data=e.data,
            )
            for e in events
        ],
        actions=[_action_out(a) for a in actions],
        plan=plan_of(case),
        summary=summary.stored_or_rules(case, row, events),
        secret=(await secret_rows(session, [secret]))[0] if secret else None,
        credential=shown[0] if shown else None,
    )
