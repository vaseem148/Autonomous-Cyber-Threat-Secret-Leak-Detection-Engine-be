"""Machine credentials, who uses them, and how strange that looks."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, tz_datetime, uuid_pk


class Credential(Base):
    """A key that programs use. The company's vault tells Kashif only its fingerprint."""

    __tablename__ = "credentials"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(60))  # stable name, for example "orders-db"
    name: Mapped[str] = mapped_column(String(120))
    rule: Mapped[str] = mapped_column(String(40))
    provider: Mapped[str] = mapped_column(String(40))
    team: Mapped[str | None] = mapped_column(String(40))
    environment: Mapped[str] = mapped_column(String(16), default="production")
    fingerprint: Mapped[str] = mapped_column(String(64))  # of the value that is valid now
    mask: Mapped[str] = mapped_column(String(40), default="")
    generation: Mapped[int] = mapped_column(Integer, default=1)  # goes up with every new value
    # Can a second key work next to the first one while services move over?
    can_overlap: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(12), default="active")  # active | rotating
    rotated_at: Mapped[datetime | None] = tz_datetime()
    # What the engine has learned about its ordinary use; see app/engine/evidence.py.
    watch: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    log_odds: Mapped[float] = mapped_column(Float, default=0.0, server_default="0")
    created_at: Mapped[datetime] = created_at()

    __table_args__ = (UniqueConstraint("workspace_id", "key"),)


class Actor(Base):
    """Somebody or something that used a credential, as the provider's log describes it."""

    __tablename__ = "actors"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    credential_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE")
    )
    key: Mapped[str] = mapped_column(String(80))  # service key or network, unique per credential
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(12))  # service | person | unknown
    network: Mapped[str] = mapped_column(String(120))
    network_kind: Mapped[str] = mapped_column(
        String(12)
    )  # cloud | office | home | hosting | hidden
    country: Mapped[str] = mapped_column(String(2))
    agent: Mapped[str] = mapped_column(String(120))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # ours: part of the ordinary use. watched: new, not decided. stranger: behind an alarm.
    standing: Mapped[str] = mapped_column(String(10), default="watched")
    trusted_by: Mapped[str | None] = mapped_column(String(80))
    truth: Mapped[bool | None] = mapped_column(Boolean)  # simulated companies only: a thief?

    __table_args__ = (UniqueConstraint("credential_id", "key"),)


class UsageHour(Base):
    __tablename__ = "usage_hourly"

    credential_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE"), primary_key=True
    )
    hour: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("actors.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    calls: Mapped[int] = mapped_column(Integer)
    probes: Mapped[int] = mapped_column(Integer, default=0)  # listing, describing, "who am I"
    denied: Mapped[int] = mapped_column(Integer, default=0)
    mb: Mapped[float] = mapped_column(Float, default=0.0)  # data that left


class WatchHour(Base):
    """The evidence after every hour (log10), and the four kinds of signs that add up to it."""

    __tablename__ = "watch_hourly"

    credential_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE"), primary_key=True
    )
    hour: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    log_odds: Mapped[float] = mapped_column(Float)
    network: Mapped[float] = mapped_column(Float, default=0.0)
    probing: Mapped[float] = mapped_column(Float, default=0.0)
    refused: Mapped[float] = mapped_column(Float, default=0.0)
    volume: Mapped[float] = mapped_column(Float, default=0.0)

    __table_args__ = (Index("ix_watch_hourly_hour", "hour"),)
