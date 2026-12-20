import uuid
from datetime import datetime

from fastapi import APIRouter
from pydantic import Field

from app.core.schemas import ERROR_RESPONSES, ApiModel, OkResponse
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser
from app.modules.keys import service
from app.modules.keys.models import ApiKey
from app.modules.workspaces.access import require_in_workspace, require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["keys"], responses=ERROR_RESPONSES)


class KeyIn(ApiModel):
    name: str = Field(min_length=2, max_length=80)


class KeyOut(ApiModel):
    id: uuid.UUID
    name: str
    last4: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class KeyCreated(KeyOut):
    key: str = Field(description="Shown once; only its hash is stored")


@router.get("/workspaces/{workspace_id}/keys", response_model=list[KeyOut])
async def list_keys(workspace_id: uuid.UUID, user: AuthUser, session: SessionDep) -> list[KeyOut]:
    await require_workspace(session, workspace_id, user.id, Role.OWNER)
    return [KeyOut.model_validate(k) for k in await service.list_keys(session, workspace_id)]


@router.post("/workspaces/{workspace_id}/keys", response_model=KeyCreated, status_code=201)
async def create_key(
    workspace_id: uuid.UUID, data: KeyIn, user: AuthUser, services: ServicesDep
) -> KeyCreated:
    async with services.db.session() as session, session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        row, key = await service.create_key(session, ws, data.name, user)
        return KeyCreated(**KeyOut.model_validate(row).model_dump(), key=key)


@router.delete("/keys/{key_id}", response_model=OkResponse)
async def revoke_key(key_id: uuid.UUID, user: AuthUser, services: ServicesDep) -> OkResponse:
    async with services.db.session() as session, session.begin():
        row, ws, _ = await require_in_workspace(
            session, ApiKey, key_id, user.id, Role.OWNER, what="Key"
        )
        await service.revoke_key(session, ws, row, user.name)
    return OkResponse()
