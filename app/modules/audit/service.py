"""A log that shows when somebody has tampered with it."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.schemas import Text
from app.modules.audit.models import AuditEntry
from app.modules.audit.schemas import AuditCheck, AuditOut, AuditPage
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace

START = "0" * 64
ACTIONS: dict[str, tuple[str, str]] = {
    "installed": ("Kashif installed", "تركيب كاشف"),
    "key.revoked": ("Key revoked", "إلغاء مفتاح"),
    "key.rotated": ("Key replaced", "استبدال مفتاح"),
    "case.decided": ("Decision on a case", "قرار في قضية"),
    "case.refused": ("Proposal refused", "رفض اقتراح"),
    "case.closed": ("Case closed", "إغلاق قضية"),
    "verdict.changed": ("Finding judged by a person", "حكم شخص على نتيجة"),
    "user.trusted": ("User of a key confirmed", "تأكيد مستخدم لمفتاح"),
    "user.distrusted": ("User of a key marked as a stranger", "تصنيف مستخدم لمفتاح كغريب"),
    "policy.changed": ("Policy changed", "تغيير السياسة"),
    "member.added": ("Member added", "إضافة عضو"),
    "member.changed": ("Role changed", "تغيير دور"),
    "member.removed": ("Member removed", "إزالة عضو"),
    "apikey.created": ("API key created", "إنشاء مفتاح برمجي"),
    "apikey.revoked": ("API key revoked", "إلغاء مفتاح برمجي"),
    "webhook.changed": ("Webhook changed", "تغيير عنوان التنبيهات"),
    "decoy.created": ("Decoy placed", "وضع طعم"),
    "decoy.removed": ("Decoy removed", "إزالة طعم"),
    "attack.started": ("Simulated attack started", "بدء هجوم محاكى"),
}


def digest(entry: AuditEntry) -> str:
    """Hash of everything in the entry, including the hash of the entry before it."""
    content = json.dumps(
        [
            entry.seq,
            entry.at.astimezone(UTC).isoformat(timespec="microseconds"),
            entry.by,
            entry.action,
            entry.subject,
            entry.data,
            entry.prev_hash,
        ],
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(content.encode()).hexdigest()


async def record(
    session: AsyncSession,
    ws: Workspace,
    by: str,
    action: str,
    subject: str,
    *,
    at: datetime | None = None,
    data: dict[str, Any] | None = None,
) -> AuditEntry:
    """Add an entry in the current transaction. Entries of one workspace are written one after the
    other, because each needs the hash of the one before."""
    assert action in ACTIONS
    await session.execute(select(Workspace.id).where(Workspace.id == ws.id).with_for_update())
    last = (
        await session.execute(
            select(AuditEntry.seq, AuditEntry.hash)
            .where(AuditEntry.workspace_id == ws.id)
            .order_by(AuditEntry.seq.desc())
            .limit(1)
        )
    ).one_or_none()
    entry = AuditEntry(
        workspace_id=ws.id,
        seq=last.seq + 1 if last else 1,
        at=at or workspace_now(ws),
        by=by[:80],
        action=action,
        subject=subject[:200],
        data=data or {},
        prev_hash=last.hash if last else START,
        hash="",
    )
    entry.hash = digest(entry)
    session.add(entry)
    await session.flush()
    return entry


async def page(session: AsyncSession, ws: Workspace, *, page: int, page_size: int) -> AuditPage:
    total = await session.scalar(
        select(func.count()).select_from(AuditEntry).where(AuditEntry.workspace_id == ws.id)
    )
    rows = await session.scalars(
        select(AuditEntry)
        .where(AuditEntry.workspace_id == ws.id)
        .order_by(AuditEntry.seq.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return AuditPage(
        items=[
            AuditOut(
                seq=r.seq,
                at=r.at,
                by=r.by,
                action=Text(en=ACTIONS[r.action][0], ar=ACTIONS[r.action][1]),
                subject=r.subject,
                hash=r.hash,
            )
            for r in rows
        ],
        total=total or 0,
        page=page,
        page_size=page_size,
    )


async def check(session: AsyncSession, ws: Workspace) -> AuditCheck:
    previous, entries = START, 0
    rows = await session.stream_scalars(
        select(AuditEntry)
        .where(AuditEntry.workspace_id == ws.id)
        .order_by(AuditEntry.seq)
        .execution_options(yield_per=500)
    )
    async for row in rows:
        entries += 1
        if row.seq != entries or row.prev_hash != previous or row.hash != digest(row):
            return AuditCheck(ok=False, entries=entries, broken_at=row.seq, head=previous)
        previous = row.hash
    return AuditCheck(ok=True, entries=entries, broken_at=None, head=previous)
