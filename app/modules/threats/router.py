import uuid

from fastapi import APIRouter

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, SettingsDep
from app.modules.threats import service
from app.modules.threats.models import Actor, Credential
from app.modules.threats.schemas import CredentialDetail, CredentialRow, TrustIn
from app.modules.workspaces.access import require_in_workspace, require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["threats"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/credentials", response_model=list[CredentialRow])
async def list_credentials(
    workspace_id: uuid.UUID, user: AuthUser, session: SessionDep
) -> list[CredentialRow]:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.credential_rows(session, ws)


@router.get("/credentials/{credential_id}", response_model=CredentialDetail)
async def get_credential(
    credential_id: uuid.UUID, user: AuthUser, session: SessionDep, settings: SettingsDep
) -> CredentialDetail:
    credential, ws, _ = await require_in_workspace(
        session, Credential, credential_id, user.id, what="Key"
    )
    return await service.credential_detail(session, settings, ws, credential)


@router.post("/actors/{actor_id}/standing", response_model=CredentialDetail)
async def set_standing(
    actor_id: uuid.UUID, data: TrustIn, user: AuthUser, services: ServicesDep
) -> CredentialDetail:
    """A person says whether this user of the key is one of ours."""
    async with services.db.session() as session, session.begin():
        actor, ws, _ = await require_in_workspace(
            session, Actor, actor_id, user.id, Role.ANALYST, what="User"
        )
        credential = await session.get_one(Credential, actor.credential_id)
        settings = services.settings
        await service.set_standing(
            session, settings, ws, credential, actor, ours=data.ours, by=user.name
        )
        return await service.credential_detail(session, settings, ws, credential)
