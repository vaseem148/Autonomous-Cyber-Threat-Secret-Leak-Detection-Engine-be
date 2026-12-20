import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.schemas import ApiModel

DecoyKind = Literal["api", "database", "webhook"]


class DecoyIn(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    kind: DecoyKind = "api"
    place: str = Field(min_length=2, max_length=200, description="Where you will leave it")


class DecoyOut(ApiModel):
    id: uuid.UUID
    name: str
    kind: DecoyKind
    place: str
    snippet: str = Field(description="Text to leave there, for example in a settings file")
    is_public_demo: bool
    created_by: str | None
    created_at: datetime
    hits: int
    last_hit_at: datetime | None


class HitOut(ApiModel):
    id: int
    at: datetime
    network: str
    agent: str
    method: str
