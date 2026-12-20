from datetime import datetime

from pydantic import Field

from app.core.schemas import ApiModel, Page, Text


class AuditOut(ApiModel):
    seq: int
    at: datetime
    by: str
    action: Text
    subject: str
    hash: str


class AuditPage(Page[AuditOut]):
    pass


class AuditCheck(ApiModel):
    ok: bool
    entries: int
    broken_at: int | None = Field(description="Number of the first entry that does not fit")
    head: str = Field(description="Hash of the newest entry. Write it down somewhere else")
