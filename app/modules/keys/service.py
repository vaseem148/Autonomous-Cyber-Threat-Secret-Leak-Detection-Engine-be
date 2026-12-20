"""Keys for programs: the command line tool and log exporters."""

import hashlib
import secrets
import uuid
from collections.abc import Sequence
from datetime import timedelta

from fastapi import Request
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import Conflict, Unauthorized
from app.core.ratelimit import RateLimiter, client_ip
from app.core.timeutil import utcnow
from app.modules.audit.service import record
from app.modules.auth.deps import CurrentUser
from app.modules.keys.models import ApiKey
from app.modules.workspaces.models import Workspace

PREFIX = "kashif_"
MAX_KEYS = 20


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


async def list_keys(session: AsyncSession, workspace_id: uuid.UUID) -> Sequence[ApiKey]:
    rows = await session.scalars(
        select(ApiKey)
        .where(ApiKey.workspace_id == workspace_id)
        .order_by(ApiKey.revoked_at.isnot(None), ApiKey.created_at.desc())
        .limit(100)
    )
    return rows.all()


async def create_key(
    session: AsyncSession, ws: Workspace, name: str, user: CurrentUser
) -> tuple[ApiKey, str]:
    """The key is returned once and never stored."""
    if ws.is_simulated:
        raise Conflict("DEMO_ONLY", "The demo hands out no keys. Create your own workspace.")
    active = await session.scalar(
        select(func.count()).where(ApiKey.workspace_id == ws.id, ApiKey.revoked_at.is_(None))
    )
    if (active or 0) >= MAX_KEYS:
        raise Conflict("TOO_MANY_KEYS", "Revoke a key that you no longer need first.")
    key = PREFIX + secrets.token_urlsafe(32)
    row = ApiKey(
        workspace_id=ws.id, name=name, key_hash=hash_key(key), last4=key[-4:], created_by=user.id
    )
    session.add(row)
    await record(session, ws, user.name, "apikey.created", f"{name} (…{key[-4:]})")
    await session.refresh(row)
    return row, key


async def revoke_key(session: AsyncSession, ws: Workspace, row: ApiKey, by: str) -> None:
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        await record(session, ws, by, "apikey.revoked", f"{row.name} (…{row.last4})")


async def find_key(
    session: AsyncSession, limiter: RateLimiter, request: Request, authorization: str | None
) -> ApiKey:
    """The key of `Authorization: Bearer …`, or 401. Guessing is slowed down per address."""
    scheme, _, key = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not key.startswith(PREFIX):
        raise Unauthorized(
            "Send your API key as: Authorization: Bearer kashif_…", code="KEY_MISSING"
        )
    row: ApiKey | None = await session.scalar(
        select(ApiKey).where(ApiKey.key_hash == hash_key(key.strip()), ApiKey.revoked_at.is_(None))
    )
    if row is None:
        limiter.hit(f"badkey:{client_ip(request)}", capacity=20, per_seconds=60)
        raise Unauthorized("Unknown or revoked key", code="KEY_INVALID")
    limiter.hit(f"key:{row.id}", capacity=120, per_seconds=60)
    now = utcnow()
    if row.last_used_at is None or now - row.last_used_at > timedelta(minutes=1):
        await session.execute(update(ApiKey).where(ApiKey.id == row.id).values(last_used_at=now))
        await session.commit()
        await session.refresh(row)
    return row
