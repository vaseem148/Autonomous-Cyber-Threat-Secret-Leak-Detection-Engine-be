import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from app.core.schemas import ERROR_RESPONSES
from app.deps import SessionDep
from app.modules.audit import service
from app.modules.audit.schemas import AuditCheck, AuditPage
from app.modules.auth.deps import AuthUser
from app.modules.workspaces.access import require_workspace

router = APIRouter(tags=["audit"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/audit", response_model=AuditPage)
async def list_entries(
    workspace_id: uuid.UUID,
    user: AuthUser,
    session: SessionDep,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100, alias="pageSize")] = 25,
) -> AuditPage:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.page(session, ws, page=page, page_size=page_size)


@router.get("/workspaces/{workspace_id}/audit/check", response_model=AuditCheck)
async def check(workspace_id: uuid.UUID, user: AuthUser, session: SessionDep) -> AuditCheck:
    """Compute the whole chain of hashes again."""
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.check(session, ws)
