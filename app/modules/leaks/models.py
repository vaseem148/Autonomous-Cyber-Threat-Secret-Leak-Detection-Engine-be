"""What was found in the code. Raw secrets never reach these tables: only a mask, a fingerprint
and the place."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    UniqueConstraint,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import created_at, tz_datetime, uuid_pk


class Repo(Base):
    __tablename__ = "repos"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(160))
    is_public: Mapped[bool] = mapped_column(Boolean, default=False)
    language: Mapped[str | None] = mapped_column(String(24))
    team: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = created_at()

    __table_args__ = (UniqueConstraint("workspace_id", "name"),)


class Commit(Base):
    __tablename__ = "commits"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    repo_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), index=True
    )
    sha: Mapped[str] = mapped_column(String(40))
    author: Mapped[str] = mapped_column(String(80))
    message: Mapped[str] = mapped_column(String(200))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    files: Mapped[int] = mapped_column(Integer, default=1)
    lines: Mapped[int] = mapped_column(Integer, default=0)
    leaks: Mapped[int] = mapped_column(Integer, default=0)  # findings that count as real
    lookalikes: Mapped[int] = mapped_column(Integer, default=0)  # findings that were set aside

    __table_args__ = (Index("ix_commits_workspace_at", "workspace_id", "at"),)


class Secret(Base):
    """One leaked credential (or look-alike), however many times it occurs."""

    __tablename__ = "secrets"

    id: Mapped[uuid.UUID] = uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    rule: Mapped[str] = mapped_column(String(40))
    provider: Mapped[str] = mapped_column(String(40))
    mask: Mapped[str] = mapped_column(String(40))
    probability: Mapped[float] = mapped_column(Float)
    verdict: Mapped[str] = mapped_column(String(8))  # leak | review | ignored
    # open | rotating | revoked | false_alarm | ignored
    status: Mapped[str] = mapped_column(String(12))
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    facts: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict)
    layers: Mapped[list[str]] = mapped_column(JSONB, default=list)
    # Where it was seen first, and what the open places add up to.
    repo_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("repos.id", ondelete="CASCADE"))
    path: Mapped[str] = mapped_column(String(300))
    author: Mapped[str] = mapped_column(String(80))
    is_public: Mapped[bool] = mapped_column(Boolean, default=False)
    leaked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    found_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = tz_datetime()
    credential_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="SET NULL"), index=True
    )
    # What simpler tools would say about the same string, for the comparison on the accuracy page.
    regex_hit: Mapped[bool] = mapped_column(Boolean, default=True)
    entropy_hit: Mapped[bool] = mapped_column(Boolean, default=True)
    # Simulated companies only: is it real? Nothing but the accuracy page may read this column.
    truth: Mapped[bool | None] = mapped_column(Boolean)

    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint"),
        Index("ix_secrets_workspace_found", "workspace_id", "found_at"),
    )


class Occurrence(Base):
    __tablename__ = "occurrences"

    id: Mapped[uuid.UUID] = uuid_pk()
    secret_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("secrets.id", ondelete="CASCADE"))
    repo_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repos.id", ondelete="CASCADE"), index=True
    )
    path: Mapped[str] = mapped_column(String(300))
    line: Mapped[int] = mapped_column(Integer)
    sha: Mapped[str] = mapped_column(String(40))
    author: Mapped[str] = mapped_column(String(80))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    still_there: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    # A few lines around it, with every secret already masked.
    excerpt: Mapped[str | None] = mapped_column(String(2000))

    __table_args__ = (UniqueConstraint("secret_id", "repo_id", "path", "line", "sha"),)
