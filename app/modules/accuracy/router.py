import uuid

from fastapi import APIRouter

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.accuracy import service
from app.modules.accuracy.schemas import AccuracyOut
from app.modules.auth.deps import AuthUser
from app.modules.workspaces.access import require_workspace

router = APIRouter(tags=["accuracy"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/accuracy", response_model=AccuracyOut)
async def accuracy(
    workspace_id: uuid.UUID, user: AuthUser, session: SessionDep, services: ServicesDep
) -> AccuracyOut:
    """How often the scanner, the alarms and the decisions were right. Demo companies only."""
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.graded(services, session, ws)
