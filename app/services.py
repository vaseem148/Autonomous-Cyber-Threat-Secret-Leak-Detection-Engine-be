"""The long-lived objects that requests and background work share."""

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.ai.claude import Claude
from app.core.config import Settings
from app.core.db import Database
from app.core.realtime import RealtimeHub
from app.seed.status import SeedStatus
from app.sim.live import LiveCompany


@dataclass
class Services:
    settings: Settings
    db: Database
    claude: Claude
    hub: RealtimeHub
    company: LiveCompany
    webhook_transport: httpx.AsyncBaseTransport | None = None
    seed: SeedStatus = field(default_factory=SeedStatus)
    grading: asyncio.Lock = field(default_factory=asyncio.Lock)
    grades: dict[uuid.UUID, tuple[Any, Any]] = field(default_factory=dict)
