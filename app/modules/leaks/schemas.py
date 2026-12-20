import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.schemas import ApiModel, Page, Text
from app.modules.public.schemas import FactOut, ReasonOut, Verdict
from app.modules.threats.schemas import CredentialDetail, CredentialRef

SecretStatus = Literal["open", "rotating", "revoked", "false_alarm", "ignored"]
Severity = Literal["critical", "high", "medium", "low"]
CaseStatus = Literal["open", "waiting", "working", "closed"]


class CaseRef(ApiModel):
    id: uuid.UUID
    number: int
    severity: Severity
    status: CaseStatus


class SecretRow(ApiModel):
    id: uuid.UUID
    rule: str
    name: Text
    provider: str
    mask: str
    probability: float
    verdict: Verdict
    status: SecretStatus
    is_public: bool
    repository: str
    path: str
    author: str
    leaked_at: datetime
    found_at: datetime
    closed_at: datetime | None
    places: int = Field(description="How often it was found")
    credential: CredentialRef | None
    case: CaseRef | None
    log_odds: float | None = Field(description="Evidence that a stranger uses it, if known")


class SecretCounts(ApiModel):
    open: int
    review: int
    closed: int
    ignored: int
    all: int


class SecretsOut(Page[SecretRow]):
    counts: SecretCounts


class OccurrenceOut(ApiModel):
    repository: str
    path: str
    line: int
    sha: str
    author: str
    at: datetime
    still_there: bool
    excerpt: str | None = Field(description="Lines around it; every secret in them is masked")


class SecretDetail(SecretRow):
    reasons: list[ReasonOut]
    facts: list[FactOut]
    layers: list[Text]
    regex_hit: bool
    entropy_hit: bool
    occurrences: list[OccurrenceOut]
    credential_detail: CredentialDetail | None = Field(
        description="Null when the vault does not know this secret"
    )


class VerdictIn(ApiModel):
    verdict: Literal["real", "false_alarm"]


class CommitOut(ApiModel):
    id: int
    repository: str
    is_public: bool
    sha: str
    author: str
    message: str
    at: datetime
    files: int
    lines: int
    leaks: int
    lookalikes: int
