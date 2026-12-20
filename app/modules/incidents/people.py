"""What people do with a case. Everything lands in the case and in the audit log."""

import uuid
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import Conflict
from app.core.schemas import Text
from app.modules.audit.service import record
from app.modules.incidents import words
from app.modules.incidents.desk import Desk
from app.modules.incidents.models import Incident
from app.modules.incidents.policy import Policy, policy_of
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace


async def _opened(
    session: AsyncSession, settings: Settings, ws: Workspace, case_id: uuid.UUID
) -> tuple[Desk, Incident, datetime]:
    """The desk with this case on it. Somebody else may have closed it a moment ago."""
    desk = await Desk.open(session, ws, settings)
    case = desk.cases.get(case_id)
    if case is None:
        raise Conflict("CASE_CLOSED", "This case is closed.")
    return desk, case, workspace_now(ws)


async def decide(
    session: AsyncSession, settings: Settings, ws: Workspace, case_id: uuid.UUID, kind: str, by: str
) -> None:
    desk, case, now = await _opened(session, settings, ws, case_id)
    if case.kind == "decoy":
        raise Conflict("NOTHING_TO_DECIDE", "A decoy opens nothing, so there is nothing to revoke.")
    action, credential = desk.actions.get(case.id), desk.key_of(case)
    if action is not None and action.status == "running" and action.kind == kind:
        raise Conflict("ALREADY_RUNNING", "This is being done already.")
    if credential is None and kind != "revoke":
        raise Conflict("UNKNOWN_KEY", "Nobody knows who uses this secret. It can only be revoked.")
    if credential is not None and kind == "rotate" and not credential.can_overlap:
        raise Conflict("NO_SECOND_KEY", "The provider allows no second key next to the old one.")
    await desk.choose(case, kind, by, now)
    await desk.finish()


async def refuse(
    session: AsyncSession, settings: Settings, ws: Workspace, case_id: uuid.UUID, by: str
) -> None:
    desk, case, now = await _opened(session, settings, ws, case_id)
    action = desk.actions.get(case.id)
    if action is None or action.status != "proposed":
        raise Conflict("NOTHING_TO_REFUSE", "Nothing is waiting for an answer here.")
    action.status, action.decided_by, action.decided_at = "refused", by, now
    del desk.actions[case.id]
    case.status = "open"
    desk.tell(case, now, "decided", words.refused(by), by=by)
    subject = f"No. {case.number:04d}: {words.TITLES[action.kind].en}"
    await record(session, ws, by, "case.refused", subject, at=now, data={"case": case.number})
    await desk.finish()


async def note(
    session: AsyncSession,
    settings: Settings,
    ws: Workspace,
    case_id: uuid.UUID,
    text: str,
    by: str,
) -> None:
    desk, case, now = await _opened(session, settings, ws, case_id)
    desk.tell(case, now, "note", Text(en=text.strip(), ar=text.strip()), by=by, written=True)
    await desk.finish()


async def close(
    session: AsyncSession,
    settings: Settings,
    ws: Workspace,
    case_id: uuid.UUID,
    reason: str,
    by: str,
) -> None:
    desk, case, now = await _opened(session, settings, ws, case_id)
    credential = desk.key_of(case)
    if credential is not None and reason == "handled" and ws.is_simulated:
        raise Conflict("KEY_STILL_ALIVE", "The key still works. Choose how to revoke it first.")
    if credential is not None and reason == "false_alarm":
        for actor in desk.users(credential):
            if actor.standing == "stranger":
                desk.trust(case, credential, actor, by, now)
    await desk.close(case, reason, by, now + timedelta(seconds=1))
    await desk.finish()


async def set_policy(session: AsyncSession, ws: Workspace, policy: Policy, by: str) -> Policy:
    before, after = policy_of(ws).model_dump(), policy.model_dump()
    changed = {k: [before[k], v] for k, v in after.items() if before[k] != v}
    if changed:
        ws.policy = after
        await record(session, ws, by, "policy.changed", ", ".join(sorted(changed)), data=changed)
    return policy
