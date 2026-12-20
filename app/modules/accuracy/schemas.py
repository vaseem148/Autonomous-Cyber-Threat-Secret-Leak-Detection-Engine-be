import uuid
from datetime import datetime

from pydantic import Field

from app.core.schemas import ApiModel, Text


class ScannerMethod(ApiModel):
    key: str = Field(description="patterns, entropy or kashif")
    name: Text
    precision: float
    recall: float
    false_alarms: int
    missed: int


class CurveAt(ApiModel):
    threshold: float
    precision: float
    recall: float


class HardCase(ApiModel):
    secret_id: uuid.UUID
    name: Text
    mask: str
    path: str
    probability: float
    real: bool


class ScannerReport(ApiModel):
    real: int
    lookalikes: int
    commits: int
    threshold: float
    methods: list[ScannerMethod]
    curve: list[CurveAt]
    mistakes: list[HardCase]


class AlarmMethod(ApiModel):
    key: str = Field(description="new_network, volume or kashif")
    name: Text
    false_alarms_per_month: float
    caught: int
    missed: int
    median_hours: float | None


class TheftOut(ApiModel):
    credential: str
    started_at: datetime
    caught_at: datetime | None
    hours: float | None
    by_leak: bool = Field(description="The key was already being replaced when the thief came")


class AlarmReport(ApiModel):
    key_hours: int
    months: float
    promised_per_month: float
    thefts: int
    methods: list[AlarmMethod]
    cases: list[TheftOut]


class DecisionMethod(ApiModel):
    key: str = Field(description="at_once, ticket or kashif")
    name: Text
    downtime: float
    theft: float
    total: float


class DecisionReport(ApiModel):
    cases: int
    methods: list[DecisionMethod]


class OpenTime(ApiModel):
    secret_id: uuid.UUID
    leaked_at: datetime
    hours: float
    is_public: bool
    before: bool = Field(description="Leaked before Kashif was installed")
    still_open: bool


class AccuracyOut(ApiModel):
    """Only a simulated company can be graded, because only there the truth is known."""

    since: datetime
    until: datetime
    scanner: ScannerReport
    alarms: AlarmReport
    decisions: DecisionReport
    open_times: list[OpenTime]
