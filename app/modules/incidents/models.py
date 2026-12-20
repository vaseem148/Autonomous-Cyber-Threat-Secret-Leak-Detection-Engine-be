import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import tz_datetime, uuid_pk


class Incident(Base):
    """A case: a leaked secret, a stranger on a key, or a decoy that somebody used."""

    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    number: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(10))  # leak | stranger | decoy
    severity: Mapped[str] = mapped_column(String(10))  # critical | high | medium | low
    status: Mapped[str] = mapped_column(String(10))  # open | waiting | working | closed
    secret_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("secrets.id", ondelete="CASCADE"), index=True
    )
    credential_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE"), index=True
    )
    decoy_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("decoys.id", ondelete="CASCADE"), index=True
    )
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    alarm_at: Mapped[datetime | None] = tz_datetime()  # when the evidence crossed the line
    closed_at: Mapped[datetime | None] = tz_datetime()
    # The options with their expected costs at the time of the decision; see app/engine/decision.py.
    plan: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    # What it really cost in the end. Simulated companies only, for the accuracy page.
    outcome: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")

    __table_args__ = (
        UniqueConstraint("workspace_id", "number"),
        Index("ix_incidents_workspace_opened", "workspace_id", "opened_at"),
    )


class IncidentEvent(Base):
    """One step of the investigation, in the order it happened. `data` holds the numbers behind the
    sentence."""

    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
    by: Mapped[str] = mapped_column(String(80))  # "kashif" or a person's name
    text_en: Mapped[str] = mapped_column(String(600))
    text_ar: Mapped[str] = mapped_column(String(600))
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")


class Action(Base):
    """Something that changes the world: always proposed first, then decided, then carried out."""

    __tablename__ = "actions"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(10))  # revoke | rotate | wait
    # proposed | running | done | refused | replaced (by another option)
    status: Mapped[str] = mapped_column(String(10))
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = tz_datetime()
    decided_by: Mapped[str | None] = mapped_column(String(80))  # "kashif" or a person's name
    due_at: Mapped[datetime | None] = tz_datetime()  # when a running action will be finished
    done_at: Mapped[datetime | None] = tz_datetime()
    why_ask: Mapped[str | None] = mapped_column(
        String(24)
    )  # which rule of the policy wants a person
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
