"""Cases, the live page and the policy."""

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from app.core.schemas import ERROR_RESPONSES
from app.deps import ServicesDep, SessionDep
from app.modules.auth.deps import AuthUser, LimiterDep
from app.modules.incidents import live, people, service, summary
from app.modules.incidents.models import Incident
from app.modules.incidents.policy import Policy, policy_of
from app.modules.incidents.schemas import (
    CaseDetail,
    CasesOut,
    CloseIn,
    DecideIn,
    LiveOut,
    NoteIn,
    SummaryOut,
)
from app.modules.workspaces.access import keep_demo, require_in_workspace, require_workspace
from app.modules.workspaces.models import Role

router = APIRouter(tags=["cases"], responses=ERROR_RESPONSES)


@router.get("/workspaces/{workspace_id}/live", response_model=LiveOut)
async def live_page(workspace_id: uuid.UUID, user: AuthUser, session: SessionDep) -> LiveOut:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await live.live(session, ws)


@router.get("/workspaces/{workspace_id}/cases", response_model=CasesOut)
async def list_cases(
    workspace_id: uuid.UUID,
    user: AuthUser,
    session: SessionDep,
    status: Literal["active", "waiting", "closed", "all"] = "active",
    kind: Literal["leak", "stranger", "decoy"] | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100, alias="pageSize")] = 25,
) -> CasesOut:
    """`active` is everything that is not closed."""
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return await service.list_cases(
        session, ws, status=status, kind=kind, page=page, page_size=page_size
    )


@router.get("/cases/{case_id}", response_model=CaseDetail)
async def get_case(case_id: uuid.UUID, user: AuthUser, session: SessionDep) -> CaseDetail:
    case, ws, _ = await require_in_workspace(session, Incident, case_id, user.id, what="Case")
    return await service.case_detail(session, ws, case)


@router.post("/cases/{case_id}/decide", response_model=CaseDetail)
async def decide(
    case_id: uuid.UUID, data: DecideIn, user: AuthUser, services: ServicesDep
) -> CaseDetail:
    """Say yes to the proposal, or choose another option."""
    async with services.db.session() as session, session.begin():
        case, ws, _ = await require_in_workspace(
            session, Incident, case_id, user.id, Role.ANALYST, what="Case"
        )
        await people.decide(session, services.settings, ws, case.id, data.kind, user.name)
        return await service.case_detail(session, ws, case)


@router.post("/cases/{case_id}/refuse", response_model=CaseDetail)
async def refuse(case_id: uuid.UUID, user: AuthUser, services: ServicesDep) -> CaseDetail:
    """Say no to the proposal. The case stays open and the key stays alive."""
    async with services.db.session() as session, session.begin():
        case, ws, _ = await require_in_workspace(
            session, Incident, case_id, user.id, Role.ANALYST, what="Case"
        )
        await people.refuse(session, services.settings, ws, case.id, user.name)
        return await service.case_detail(session, ws, case)


@router.post("/cases/{case_id}/note", response_model=CaseDetail)
async def note(
    case_id: uuid.UUID, data: NoteIn, user: AuthUser, services: ServicesDep
) -> CaseDetail:
    async with services.db.session() as session, session.begin():
        case, ws, _ = await require_in_workspace(
            session, Incident, case_id, user.id, Role.ANALYST, what="Case"
        )
        await people.note(session, services.settings, ws, case.id, data.text, user.name)
        return await service.case_detail(session, ws, case)


@router.post("/cases/{case_id}/close", response_model=CaseDetail)
async def close(
    case_id: uuid.UUID, data: CloseIn, user: AuthUser, services: ServicesDep
) -> CaseDetail:
    async with services.db.session() as session, session.begin():
        case, ws, _ = await require_in_workspace(
            session, Incident, case_id, user.id, Role.ANALYST, what="Case"
        )
        await people.close(session, services.settings, ws, case.id, data.reason, user.name)
        return await service.case_detail(session, ws, case)


@router.post("/cases/{case_id}/summary", response_model=SummaryOut)
async def write_summary(
    case_id: uuid.UUID, user: AuthUser, services: ServicesDep, limiter: LimiterDep
) -> SummaryOut:
    """Ask Claude to read the file of the case. Without credentials the rules write it."""
    limiter.hit(f"summary:{user.id}", capacity=10, per_seconds=300)
    return await summary.refresh(services, case_id, user.id)


@router.get("/workspaces/{workspace_id}/policy", response_model=Policy)
async def get_policy(workspace_id: uuid.UUID, user: AuthUser, session: SessionDep) -> Policy:
    ws, _ = await require_workspace(session, workspace_id, user.id)
    return policy_of(ws)


@router.put("/workspaces/{workspace_id}/policy", response_model=Policy)
async def put_policy(
    workspace_id: uuid.UUID, data: Policy, user: AuthUser, services: ServicesDep
) -> Policy:
    async with services.db.session() as session, session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        keep_demo(ws)
        return await people.set_policy(session, ws, data, user.name)
