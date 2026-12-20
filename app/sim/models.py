import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.core.orm import tz_datetime


class SimState(Base):
    """The demo company: everything that decides its future. What happens in an hour follows from the
    seed, the hour and this row, so the same history can be replayed at any time."""

    __tablename__ = "sim_state"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    seed: Mapped[int] = mapped_column(Integer)
    start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # a Monday, 00:00 local
    # Thefts, outages and new networks with their hidden truth; see app/sim/world.py.
    story: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    running: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    ticked_at: Mapped[datetime | None] = tz_datetime()  # real time of the last tick
