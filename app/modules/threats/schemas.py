import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.schemas import ApiModel, Text

CredentialStatus = Literal["active", "rotating"]
Standing = Literal["ours", "watched", "stranger"]
OptionKind = Literal["revoke", "rotate", "wait"]


class CredentialRef(ApiModel):
    id: uuid.UUID
    name: str


class CredentialRow(ApiModel):
    """One tile on the wall of keys."""

    id: uuid.UUID
    key: str
    name: str
    rule: str
    rule_name: Text
    provider: str
    mask: str
    team: str | None
    environment: str
    status: CredentialStatus
    log_odds: float = Field(description="log10 of the evidence that a stranger uses it")
    calls: list[int] = Field(description="Last 24 hours, by users we know, oldest first")
    strangers: list[int] = Field(description="Last 24 hours, by users we do not know")
    leaked: bool
    case_id: uuid.UUID | None
    case_number: int | None


class ActorOut(ApiModel):
    id: uuid.UUID
    name: str
    kind: Literal["service", "person", "unknown"]
    network: str
    network_kind: Text
    country: str
    agent: str
    first_seen_at: datetime
    last_seen_at: datetime
    standing: Standing
    trusted_by: str | None
    calls: int = Field(description="Calls in the last seven days")
    denied: int


class UsagePoint(ApiModel):
    hour: datetime
    ours: int
    unknown: int = Field(description="Calls by users that nobody has vouched for")
    denied: int


class EvidencePoint(ApiModel):
    """log10 of the odds after the hour. The four kinds of signs add up to it."""

    hour: datetime
    log_odds: float
    network: float
    probing: float
    refused: float
    volume: float


class GraphNode(ApiModel):
    key: str
    name: Text
    kind: Literal["key", "system", "data"]
    value: float = Field(description="What its loss would cost, AED")
    probability: float = Field(description="That a thief with the key gets this far")
    depth: int


class GraphEdge(ApiModel):
    source: str
    target: str
    probability: float
    how: Text


class OpensOut(ApiModel):
    """Blast radius: what the key opens, directly and through other keys found on the way."""

    total: float = Field(description="Expected loss if a thief has all the time in the world, AED")
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class OptionOut(ApiModel):
    kind: OptionKind
    title: Text
    detail: Text
    downtime_cost: float
    theft_cost: float
    total: float
    at: datetime = Field(description="When the old key stops working")
    possible: bool = True


class CurvePoint(ApiModel):
    hour: int = Field(description="Hours from now")
    downtime_cost: float = Field(description="If the key were revoked at that hour")
    theft_cost: float = Field(description="Expected loss until that hour")


class PlanOut(ApiModel):
    at: datetime
    stranger_probability: float
    value_at_risk: float
    options: list[OptionOut]
    recommended: OptionKind
    curve: list[CurvePoint]
    alone: bool = Field(description="The policy lets Kashif do it without asking")
    why_ask: Text | None


class CredentialDetail(CredentialRow):
    generation: int
    rotated_at: datetime | None
    can_overlap: bool
    actors: list[ActorOut]
    usage: list[UsagePoint]
    evidence: list[EvidencePoint]
    alarm_line: float = Field(description="log10; crossing it raises the alarm")
    stranger_probability: float
    opens: OpensOut
    plan: PlanOut


class TrustIn(ApiModel):
    ours: bool = Field(description="true: this user is one of ours, stop counting it as evidence")
