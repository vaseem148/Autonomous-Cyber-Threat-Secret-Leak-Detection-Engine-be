"""The clock of the demo company, and attacks that visitors can start."""

import uuid

from fastapi import APIRouter

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep, SettingsDep
from app.modules.demo import service
from app.modules.demo.schemas import (
    AdvanceIn,
    AttackIn,
    AttackOut,
    ClockOut,
    RunningIn,
    ScenarioOut,
)
from app.modules.workspaces.models import Role

router = APIRouter(tags=["demo"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/demo", response_model=ClockOut)
async def clock(
    workspace_id: uuid.UUID, user: AuthUser, session: SessionDep, settings: SettingsDep
) -> ClockOut:
    ws, state = await service.demo_of(session, workspace_id, user, Role.VIEWER)
    return service.clock_out(ws, state, settings)


@router.post("/workspaces/{workspace_id}/demo/advance", response_model=ClockOut, status_code=202)
async def advance(
    workspace_id: uuid.UUID,
    data: AdvanceIn,
    user: AuthUser,
    services: ServicesDep,
    limiter: LimiterDep,
) -> ClockOut:
    """Skip a day or a week. It happens in the background; `demo.advanced` says when it is done."""
    limiter.hit(f"advance:{workspace_id}", capacity=12, per_seconds=600)
    return await service.advance(services, workspace_id, user, data.days)


@router.post("/workspaces/{workspace_id}/demo/running", response_model=ClockOut)
async def set_running(
    workspace_id: uuid.UUID, data: RunningIn, user: AuthUser, services: ServicesDep
) -> ClockOut:
    return await service.set_running(services, workspace_id, user, running=data.running)


@router.get("/demo/scenarios", response_model=list[ScenarioOut])
async def scenarios() -> list[ScenarioOut]:
    return service.SCENARIOS


@router.post("/workspaces/{workspace_id}/demo/attack", response_model=AttackOut)
async def attack(
    workspace_id: uuid.UUID,
    data: AttackIn,
    user: AuthUser,
    services: ServicesDep,
    limiter: LimiterDep,
) -> AttackOut:
    """Start a simulated attack on the demo company. Nothing outside of this database happens."""
    limiter.hit(f"attack:{workspace_id}", capacity=10, per_seconds=600)
    return await service.attack(services, workspace_id, user, data.scenario)
