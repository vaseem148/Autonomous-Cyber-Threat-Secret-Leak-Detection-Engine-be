"""Workspace settings and members (roles enforced in `access.py`)."""

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter
from pydantic import EmailStr, Field
from sqlalchemy import delete, func, select

from app.core.errors import AppError, Conflict, NotFound
from app.core.schemas import ERROR_RESPONSES, ApiModel, OkResponse
from app.deps import SessionDep
from app.modules.audit.service import record
from app.modules.auth.deps import AuthUser
from app.modules.auth.models import User
from app.modules.workspaces.access import keep_demo, require_workspace, workspace_now
from app.modules.workspaces.models import Membership, Role, Workspace

router = APIRouter(tags=["workspaces"], responses=ERROR_RESPONSES)


class WorkspaceOut(ApiModel):
    id: uuid.UUID
    name: str
    currency: str
    utc_offset_minutes: int
    is_simulated: bool
    installed_at: datetime | None
    clock_at: datetime
    role: Role


class WorkspacePatch(ApiModel):
    name: str = Field(min_length=2, max_length=120)


def workspace_out(ws: Workspace, role: Role) -> WorkspaceOut:
    return WorkspaceOut(
        id=ws.id,
        name=ws.name,
        currency=ws.currency,
        utc_offset_minutes=ws.utc_offset_minutes,
        is_simulated=ws.is_simulated,
        installed_at=ws.installed_at,
        clock_at=workspace_now(ws),
        role=role,
    )


@router.get("/workspaces/{workspace_id}", response_model=WorkspaceOut)
async def get_workspace(
    workspace_id: uuid.UUID, user: AuthUser, session: SessionDep
) -> WorkspaceOut:
    ws, role = await require_workspace(session, workspace_id, user.id)
    return workspace_out(ws, role)


@router.patch("/workspaces/{workspace_id}", response_model=WorkspaceOut)
async def patch_workspace(
    workspace_id: uuid.UUID, data: WorkspacePatch, user: AuthUser, session: SessionDep
) -> WorkspaceOut:
    async with session.begin():
        ws, role = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        keep_demo(ws)
        ws.name = data.name
    return workspace_out(ws, role)


# -- members --------------------------------------------------------------------------------------


class MemberOut(ApiModel):
    user_id: uuid.UUID
    email: str
    name: str
    color: str
    role: Role
    joined_at: datetime


class MemberIn(ApiModel):
    email: EmailStr
    role: Role = Role.VIEWER


class MemberPatch(ApiModel):
    role: Role


@router.get("/workspaces/{workspace_id}/members", response_model=list[MemberOut])
async def list_members(
    workspace_id: uuid.UUID, user: AuthUser, session: SessionDep
) -> list[MemberOut]:
    await require_workspace(session, workspace_id, user.id)
    rows = (
        await session.execute(
            select(User, Membership)
            .join(Membership, Membership.user_id == User.id)
            .where(Membership.workspace_id == workspace_id)
            .order_by(Membership.created_at)
        )
    ).all()
    return [
        MemberOut(
            user_id=u.id,
            email=u.email,
            name=u.name,
            color=u.color,
            role=m.role,
            joined_at=m.created_at,
        )
        for u, m in rows
    ]


@router.post("/workspaces/{workspace_id}/members", response_model=MemberOut, status_code=201)
async def add_member(
    workspace_id: uuid.UUID, data: MemberIn, user: AuthUser, session: SessionDep
) -> MemberOut:
    async with session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        keep_demo(ws)
        target = await session.scalar(
            select(User).where(func.lower(User.email) == data.email.lower())
        )
        if target is None:
            raise AppError(
                "USER_NOT_FOUND", "No account uses that email yet. Ask them to sign up first.", 404
            )
        exists = await session.scalar(
            select(Membership).where(
                Membership.workspace_id == workspace_id, Membership.user_id == target.id
            )
        )
        if exists is not None:
            raise Conflict("ALREADY_MEMBER", "That person is already a member of this workspace.")
        membership = Membership(workspace_id=workspace_id, user_id=target.id, role=data.role)
        session.add(membership)
        await session.flush()
        await record(session, ws, user.name, "member.added", f"{target.name} ({data.role})")
        return MemberOut(
            user_id=target.id,
            email=target.email,
            name=target.name,
            color=target.color,
            role=data.role,
            joined_at=membership.created_at,
        )


async def _owner_count(session: Any, workspace_id: uuid.UUID) -> int:
    return int(
        await session.scalar(
            select(func.count()).where(
                Membership.workspace_id == workspace_id, Membership.role == Role.OWNER
            )
        )
        or 0
    )


@router.patch("/workspaces/{workspace_id}/members/{user_id}", response_model=OkResponse)
async def change_role(
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    data: MemberPatch,
    user: AuthUser,
    session: SessionDep,
) -> OkResponse:
    async with session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        keep_demo(ws)
        membership = await session.scalar(
            select(Membership).where(
                Membership.workspace_id == workspace_id, Membership.user_id == user_id
            )
        )
        if membership is None:
            raise NotFound("Member")
        if (
            membership.role == Role.OWNER
            and data.role != Role.OWNER
            and await _owner_count(session, workspace_id) <= 1
        ):
            raise Conflict("LAST_OWNER", "A workspace needs at least one owner.")
        membership.role = data.role
        name = (await session.get_one(User, user_id)).name
        await record(session, ws, user.name, "member.changed", f"{name} ({data.role})")
    return OkResponse()


@router.delete("/workspaces/{workspace_id}/members/{user_id}", response_model=OkResponse)
async def remove_member(
    workspace_id: uuid.UUID, user_id: uuid.UUID, user: AuthUser, session: SessionDep
) -> OkResponse:
    async with session.begin():
        ws, _ = await require_workspace(session, workspace_id, user.id, Role.OWNER, lock=True)
        keep_demo(ws)
        membership = await session.scalar(
            select(Membership).where(
                Membership.workspace_id == workspace_id, Membership.user_id == user_id
            )
        )
        if membership is None:
            raise NotFound("Member")
        if membership.role == Role.OWNER and await _owner_count(session, workspace_id) <= 1:
            raise Conflict("LAST_OWNER", "A workspace needs at least one owner.")
        name = (await session.get_one(User, user_id)).name
        await session.execute(
            delete(Membership).where(
                Membership.workspace_id == workspace_id, Membership.user_id == user_id
            )
        )
        await record(session, ws, user.name, "member.removed", name)
    return OkResponse()
