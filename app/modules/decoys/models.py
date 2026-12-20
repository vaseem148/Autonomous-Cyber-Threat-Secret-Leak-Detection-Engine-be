import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, Identity, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, tz_datetime, uuid_pk


class Decoy(Base):
    """A credential that opens nothing. Nobody has a reason to use it, so one use is an alarm."""

    __tablename__ = "decoys"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(12))  # api | database | webhook
    place: Mapped[str] = mapped_column(String(200))  # where it was left, in words
    token: Mapped[str] = mapped_column(String(48), unique=True)
    is_public_demo: Mapped[bool] = mapped_column(default=False)  # the one on the public page
    created_by: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = created_at()
    hits: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_hit_at: Mapped[datetime | None] = tz_datetime()


class DecoyHit(Base):
    __tablename__ = "decoy_hits"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    decoy_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("decoys.id", ondelete="CASCADE"), index=True
    )
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    network: Mapped[str] = mapped_column(String(64))  # the address without its last part
    agent: Mapped[str] = mapped_column(String(200))
    method: Mapped[str] = mapped_column(String(8))
