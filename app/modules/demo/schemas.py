from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.schemas import ApiModel, Text


class ClockOut(ApiModel):
    clock: datetime
    running: bool = Field(description="The clock moves while somebody has a dashboard open")
    speed: int = Field(description="Simulated seconds per second")
    day: int
    last_day: int = Field(description="The demo stops here, to keep the database small")


class AdvanceIn(ApiModel):
    days: Literal[1, 7]


class RunningIn(ApiModel):
    running: bool


class ScenarioOut(ApiModel):
    key: str
    title: Text
    detail: Text


class AttackIn(ApiModel):
    scenario: Literal["public_leak", "quiet_thief", "false_trail"]


class AttackOut(ApiModel):
    text: Text = Field(description="What was set in motion, to be shown right away")
    credential: str
