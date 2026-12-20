"""Everything that the live page shows first. Changes arrive over the WebSocket afterwards."""

import uuid

from sqlalchemy import ColumnElement, Float, cast, extract, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engine.evidence import alarm_line
from app.modules.incidents.models import Incident
from app.modules.incidents.policy import policy_of
from app.modules.incidents.schemas import LiveOut, Numbers
from app.modules.incidents.service import case_rows
from app.modules.leaks.models import Commit, Repo, Secret
from app.modules.leaks.schemas import CommitOut
from app.modules.threats.service import credential_rows
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace

COMMITS = 20
CASES = 12


async def live(session: AsyncSession, ws: Workspace) -> LiveOut:
    policy = policy_of(ws)
    credentials = await credential_rows(session, ws)
    commits = await session.execute(
        select(Commit, Repo)
        .join(Repo, Repo.id == Commit.repo_id)
        .where(Commit.workspace_id == ws.id)
        .order_by(Commit.at.desc())
        .limit(COMMITS)
    )
    cases = await session.scalars(
        select(Incident)
        .where(Incident.workspace_id == ws.id)
        .order_by(Incident.status == "closed", Incident.opened_at.desc())
        .limit(CASES)
    )
    return LiveOut(
        clock=workspace_now(ws),
        installed_at=ws.installed_at,
        alarm_line=round(alarm_line(len(credentials), policy.false_alarms_per_month), 3),
        false_alarms_per_month=policy.false_alarms_per_month,
        numbers=await numbers(session, ws),
        credentials=credentials,
        commits=[
            CommitOut(
                id=c.id,
                repository=repo.name,
                is_public=repo.is_public,
                sha=c.sha[:7],
                author=c.author,
                message=c.message,
                at=c.at,
                files=c.files,
                lines=c.lines,
                leaks=c.leaks,
                lookalikes=c.lookalikes,
            )
            for c, repo in commits
        ],
        cases=await case_rows(session, cases.all()),
    )


async def numbers(session: AsyncSession, ws: Workspace) -> Numbers:
    now, installed = workspace_now(ws), ws.installed_at or ws.created_at
    open_cases = (
        await session.scalars(
            select(Incident).where(Incident.workspace_id == ws.id, Incident.status != "closed")
        )
    ).all()
    at_risk: dict[uuid.UUID, float] = {
        c.credential_id or c.id: float(c.plan.get("value_at_risk") or 0) for c in open_cases
    }
    scanned = select(func.count(), func.coalesce(func.sum(Commit.lookalikes), 0))
    commits, aside = (await session.execute(scanned.where(Commit.workspace_id == ws.id))).one()
    alive: ColumnElement[float] = cast(
        extract("epoch", func.coalesce(Secret.closed_at, now) - Secret.leaked_at) / 3600, Float
    )
    median = func.percentile_cont(0.5).within_group(alive)
    leaks = select(
        func.count(),
        func.count().filter(Secret.status.in_(("open", "rotating"))),
        median.filter(Secret.leaked_at < installed),
        median.filter(Secret.leaked_at >= installed),
    ).where(Secret.workspace_id == ws.id, Secret.verdict == "leak", Secret.status != "false_alarm")
    found, still_open, before, after = (await session.execute(leaks)).one()
    return Numbers(
        open_leaks=still_open,
        strangers_now=sum(1 for c in open_cases if c.alarm_at is not None),
        waiting=sum(1 for c in open_cases if c.status == "waiting"),
        value_at_risk=round(sum(at_risk.values())),
        commits_scanned=commits,
        lookalikes_set_aside=int(aside),
        leaks_found=found,
        median_hours_before=round(before, 1) if before is not None else None,
        median_hours_after=round(after, 1) if after is not None else None,
    )
