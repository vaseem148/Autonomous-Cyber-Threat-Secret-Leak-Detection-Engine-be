"""What visitors get without an account: a scan of pasted text, and the page with the decoy."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.schemas import ApiModel, Text

Verdict = Literal["leak", "review", "ignored"]


class ReasonOut(ApiModel):
    text: Text
    weight: float = Field(description="Log-odds; positive speaks for a real secret")


class FactOut(ApiModel):
    label: Text
    value: str
    tone: Literal["good", "bad", "plain"]


class ScanIn(ApiModel):
    text: str = Field(min_length=1, max_length=65_536)
    path: str | None = Field(default=None, max_length=300, description="A file name helps a little")


class ScanFinding(ApiModel):
    rule: str
    name: Text
    provider: str
    mask: str
    line: int = Field(description="First line is 1")
    column: int = Field(description="First column is 1; line, column and length mark the span")
    length: int
    layers: list[Text] = Field(description="How it was hidden, outermost first")
    facts: list[FactOut] = Field(description="Read from the key itself, without using it")
    probability: float
    verdict: Verdict
    reasons: list[ReasonOut]
    regex_hit: bool = Field(description="A plain list of patterns would report it")
    entropy_hit: bool = Field(description="Patterns with an entropy limit would report it")


class ScanOut(ApiModel):
    findings: list[ScanFinding]
    lines: int
    took_ms: float


class SampleOut(ApiModel):
    key: str
    title: Text
    path: str
    text: str


class LeakPageOut(ApiModel):
    """A file in a public repository of the demo company. The key in it is a decoy."""

    repository: str
    path: str
    text: str
    token: str
    used_today: int


class UseIn(ApiModel):
    token: str = Field(max_length=64)


class UseOut(ApiModel):
    """What Kashif knew a moment after the decoy was used."""

    at: datetime = Field(description="On the clock of the demo company")
    noticed_ms: float
    network: str = Field(description="Your address without its last part; nothing more is kept")
    browser: str
    case_id: uuid.UUID
    case_number: int
    steps: list[Text]


class CliConfigOut(ApiModel):
    fingerprint_key: str = Field(description="Hex. Turns a secret into a fingerprint on your side")
    repository: str | None = None


class UploadedReason(ApiModel):
    key: str = Field(max_length=40)
    weight: float = Field(ge=-50, le=50)


class UploadedFinding(ApiModel):
    rule: str = Field(max_length=40)
    mask: str = Field(max_length=40)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{32}$")
    path: str = Field(min_length=1, max_length=300)
    line: int = Field(ge=1, le=10_000_000)
    commit: str | None = Field(default=None, max_length=40)
    author: str | None = Field(default=None, max_length=80)
    committed_at: datetime | None = None
    still_there: bool = True
    layers: list[str] = Field(default_factory=list, max_length=6)
    facts: dict[str, str] = Field(default_factory=dict, max_length=20)
    probability: float = Field(ge=0, le=1)
    reasons: list[UploadedReason] = Field(default_factory=list, max_length=10)


class FindingsIn(ApiModel):
    repository: str = Field(min_length=1, max_length=160)
    is_public: bool = False
    findings: list[UploadedFinding] = Field(max_length=500)


class FindingsOut(ApiModel):
    stored: int
    new: int
    cases: list[int] = Field(description="Numbers of the cases that were opened")


class UsageRow(ApiModel):
    """How one user of a key used it during one hour, from the provider's log."""

    fingerprint: str = Field(pattern=r"^[0-9a-f]{32}$")
    name: str = Field(min_length=1, max_length=120, description="Name of the key")
    rule: str = Field(max_length=40)
    hour: datetime
    actor: str = Field(min_length=1, max_length=80, description="Service name or network")
    network: str = Field(max_length=120)
    network_kind: Literal["cloud", "office", "home", "hosting", "hidden"]
    country: str = Field(default="ZZ", pattern=r"^[A-Z]{2}$")
    agent: str = Field(default="", max_length=120)
    calls: int = Field(ge=0, le=1_000_000_000)
    probes: int = Field(default=0, ge=0, le=1_000_000_000)
    denied: int = Field(default=0, ge=0, le=1_000_000_000)
    mb: float = Field(default=0, ge=0, le=1e12)


class UsageIn(ApiModel):
    rows: list[UsageRow] = Field(min_length=1, max_length=2000)


class UsageOut(ApiModel):
    stored: int
    alarms: list[uuid.UUID] = Field(description="Keys whose evidence crossed the alarm line")
