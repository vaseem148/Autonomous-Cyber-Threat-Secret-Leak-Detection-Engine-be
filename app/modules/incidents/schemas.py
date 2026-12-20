import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from app.core.schemas import ApiModel, Page, Text
from app.modules.leaks.schemas import CaseStatus, CommitOut, SecretRow, Severity
from app.modules.threats.schemas import CredentialRow, OptionKind, PlanOut

CaseKind = Literal["leak", "stranger", "decoy"]
ActionStatus = Literal["proposed", "running", "done", "refused", "replaced"]


class CaseRow(ApiModel):
    id: uuid.UUID
    number: int
    kind: CaseKind
    severity: Severity
    status: CaseStatus
    title: Text
    opened_at: datetime
    alarm_at: datetime | None
    closed_at: datetime | None
    mask: str | None
    repository: str | None
    is_public: bool
    log_odds: float | None
    value_at_risk: float | None
    waiting_for: OptionKind | None = Field(description="The action that needs a person's yes")
    decided_by: str | None = Field(description="'kashif' or a person's name")


class CaseCounts(ApiModel):
    open: int
    waiting: int
    working: int
    closed: int


class CasesOut(Page[CaseRow]):
    counts: CaseCounts


class EventOut(ApiModel):
    id: int
    at: datetime
    kind: str = Field(
        description="found, facts, used_by, evidence, opens, options, asked, decided, started, "
        "moved, revoked, refused_calls, alarm, note, closed"
    )
    by: str = Field(description="'kashif' or a person's name")
    text: Text
    data: dict[str, Any]


class ActionOut(ApiModel):
    id: uuid.UUID
    kind: OptionKind
    title: Text
    status: ActionStatus
    proposed_at: datetime
    decided_at: datetime | None
    decided_by: str | None
    due_at: datetime | None
    done_at: datetime | None
    why_ask: Text | None


class SummaryOut(ApiModel):
    text: Text
    next: list[Text] = Field(description="What a person should look at next")
    source: Literal["claude", "rules"]
    at: datetime


class CaseDetail(CaseRow):
    events: list[EventOut]
    actions: list[ActionOut]
    plan: PlanOut | None
    summary: SummaryOut
    secret: SecretRow | None
    credential: CredentialRow | None


class DecideIn(ApiModel):
    kind: OptionKind = Field(description="What to do; it may differ from the proposal")


class NoteIn(ApiModel):
    text: str = Field(min_length=2, max_length=500)


class CloseIn(ApiModel):
    reason: Literal["handled", "false_alarm"]


class Numbers(ApiModel):
    """The line of numbers on top of the live page."""

    open_leaks: int
    strangers_now: int
    waiting: int
    value_at_risk: float = Field(description="Expected loss over all open cases, AED")
    commits_scanned: int
    lookalikes_set_aside: int
    leaks_found: int
    median_hours_before: float | None = Field(
        description="How long a leaked key stayed alive before Kashif was installed"
    )
    median_hours_after: float | None


class LiveOut(ApiModel):
    clock: datetime
    installed_at: datetime | None
    alarm_line: float = Field(description="log10 of the odds that raise the alarm")
    false_alarms_per_month: float = Field(description="The promise behind the alarm line")
    numbers: Numbers
    credentials: list[CredentialRow]
    commits: list[CommitOut]
    cases: list[CaseRow] = Field(description="Open ones first, then the newest closed ones")
