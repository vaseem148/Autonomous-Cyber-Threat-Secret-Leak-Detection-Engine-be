import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Integer, String, false
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, str_enum, tz_datetime, uuid_pk


class Role(StrEnum):
    OWNER = "owner"
    ANALYST = "analyst"
    VIEWER = "viewer"


ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.OWNER: 2}


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120))
    currency: Mapped[str] = mapped_column(String(3), default="AED", server_default="AED")
    utc_offset_minutes: Mapped[int] = mapped_column(Integer, default=240, server_default="240")
    # Key of the HMAC that turns a secret into a fingerprint (encrypted). The secret itself is never
    # stored: the same key found twice is recognised by its fingerprint.
    fingerprint_key_encrypted: Mapped[str] = mapped_column(String(300))
    # What Kashif may do without asking; see app/modules/incidents/policy.py.
    policy: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    webhook_url: Mapped[str | None] = mapped_column(String(500))
    webhook_secret_encrypted: Mapped[str | None] = mapped_column(String(300))
    # Before this moment nobody watched: the history was scanned in one go on that day.
    installed_at: Mapped[datetime | None] = tz_datetime()
    # Simulated workspaces run on the clock of the demo company.
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    clock_at: Mapped[datetime | None] = tz_datetime()
    created_at: Mapped[datetime] = created_at()


class Membership(Base):
    __tablename__ = "memberships"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    role: Mapped[Role] = mapped_column(str_enum(Role, "role"))
    created_at: Mapped[datetime] = created_at()
