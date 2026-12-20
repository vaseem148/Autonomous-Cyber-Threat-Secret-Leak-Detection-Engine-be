import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, SettingsDep
from app.modules.leaks import service
from app.modules.leaks.models import Secret
from app.modules.leaks.schemas import SecretDetail, SecretsOut, VerdictIn
from app.modules.workspaces.access import require_in_workspace, require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["leaks"], responses=ERROR_RESPONSES)
View = Literal["open", "review", "closed", "ignored", "all"]


@router.get("/workspaces/{workspace_id}/secrets", response_model=SecretsOut)
async def list_secrets(
    workspace_id: uuid.UUID,
    user: AuthUser,
    session: SessionDep,
    view: View = "open",
    q: Annotated[str, Query(max_length=80)] = "",
    public: bool | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100, alias="pageSize")] = 25,
) -> SecretsOut:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.list_secrets(
        session, ws, view=view, q=q.strip(), public=public, page=page, page_size=page_size
    )


@router.get("/secrets/{secret_id}", response_model=SecretDetail)
async def get_secret(
    secret_id: uuid.UUID, user: AuthUser, session: SessionDep, settings: SettingsDep
) -> SecretDetail:
    secret, ws, _ = await require_in_workspace(session, Secret, secret_id, user.id, what="Secret")
    return await service.secret_detail(session, settings, ws, secret)


@router.post("/secrets/{secret_id}/verdict", response_model=SecretDetail)
async def set_verdict(
    secret_id: uuid.UUID, data: VerdictIn, user: AuthUser, services: ServicesDep
) -> SecretDetail:
    """A person overrules the classifier. "real" opens a case, "false_alarm" closes it."""
    async with services.db.session() as session, session.begin():
        _, ws, _ = await require_in_workspace(
            session, Secret, secret_id, user.id, Role.ANALYST, what="Secret"
        )
        settings = services.settings
        secret = await service.set_verdict(
            session, settings, ws, secret_id, data.verdict, user.name
        )
        return await service.secret_detail(session, settings, ws, secret)
