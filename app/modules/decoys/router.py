import uuid

from fastapi import APIRouter

from app.core.schemas import ERROR_RESPONSES, OkResponse
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep
from app.modules.decoys import service
from app.modules.decoys.models import Decoy
from app.modules.decoys.schemas import DecoyIn, DecoyOut, HitOut
from app.modules.workspaces.access import require_in_workspace, require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["decoys"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/decoys", response_model=list[DecoyOut])
async def list_decoys(
    workspace_id: uuid.UUID, user: AuthUser, services: ServicesDep, session: SessionDep
) -> list[DecoyOut]:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.list_decoys(session, services.settings, ws)


@router.post("/workspaces/{workspace_id}/decoys", response_model=DecoyOut, status_code=201)
async def create_decoy(
    workspace_id: uuid.UUID,
    data: DecoyIn,
    user: AuthUser,
    services: ServicesDep,
    limiter: LimiterDep,
) -> DecoyOut:
    limiter.hit(f"decoy:{user.id}", capacity=20, per_seconds=600)
    async with services.db.session() as session, session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.ANALYST)
        return await service.create(session, services.settings, ws, data, user.name)


@router.delete("/decoys/{decoy_id}", response_model=OkResponse)
async def delete_decoy(decoy_id: uuid.UUID, user: AuthUser, services: ServicesDep) -> OkResponse:
    async with services.db.session() as session, session.begin():
        decoy, ws, _ = await require_in_workspace(
            session, Decoy, decoy_id, user.id, Role.ANALYST, what="Decoy"
        )
        await service.remove(session, ws, decoy, user.name)
    return OkResponse()


@router.get("/decoys/{decoy_id}/hits", response_model=list[HitOut])
async def list_hits(decoy_id: uuid.UUID, user: AuthUser, session: SessionDep) -> list[HitOut]:
    decoy, _, _ = await require_in_workspace(session, Decoy, decoy_id, user.id, what="Decoy")
    return await service.hits(session, decoy)
