"""Leaked secrets, as the website shows them, and what people say about them."""

import uuid
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import Conflict
from app.modules.audit.service import record
from app.modules.incidents.desk import Desk
from app.modules.incidents.models import Incident
from app.modules.leaks.models import Occurrence, Repo, Secret
from app.modules.leaks.schemas import (
    CaseRef,
    OccurrenceOut,
    SecretCounts,
    SecretDetail,
    SecretRow,
    SecretsOut,
)
from app.modules.public.present import chance, facts_out, layers_out, reasons_out, rule_name
from app.modules.threats.models import Credential
from app.modules.threats.schemas import CredentialRef
from app.modules.threats.service import credential_detail
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace

MAX_PLACES = 20
OPEN = Secret.status.in_(("open", "rotating"))
VIEWS: dict[str, ColumnElement[bool] | None] = {
    "open": and_(OPEN, Secret.verdict == "leak"),
    "review": and_(OPEN, Secret.verdict == "review"),
    "closed": Secret.status.in_(("revoked", "false_alarm")),
    "ignored": Secret.status == "ignored",
    "all": None,
}


def _search(q: str) -> ColumnElement[bool]:
    like = "%" + q.replace("\\", r"\\").replace("%", r"\%").replace("_", r"\_") + "%"
    columns = (Repo.name, Secret.path, Secret.author, Secret.mask, Secret.rule, Secret.provider)
    return or_(*(c.ilike(like) for c in columns), Credential.name.ilike(like))


async def secret_rows(session: AsyncSession, secrets: Sequence[Secret]) -> list[SecretRow]:
    if not secrets:
        return []
    ids = [s.id for s in secrets]
    keys = {s.credential_id for s in secrets if s.credential_id is not None}
    repos = {
        r.id: r
        for r in await session.scalars(
            select(Repo).where(Repo.id.in_({s.repo_id for s in secrets}))
        )
    }
    credentials = {
        c.id: c for c in await session.scalars(select(Credential).where(Credential.id.in_(keys)))
    }
    counted = await session.execute(
        select(Occurrence.secret_id, func.count())
        .where(Occurrence.secret_id.in_(ids))
        .group_by(Occurrence.secret_id)
    )
    places = dict(counted.all())
    cases = (
        await session.scalars(
            select(Incident)
            .where(or_(Incident.secret_id.in_(ids), Incident.credential_id.in_(keys)))
            .order_by(Incident.opened_at.desc())
        )
    ).all()

    def case_for(secret: Secret) -> CaseRef | None:
        """Its own case, or the one that was open for the same key when it was found."""
        own = next((c for c in cases if c.secret_id == secret.id), None) or next(
            (
                c
                for c in cases
                if c.credential_id is not None
                and c.credential_id == secret.credential_id
                and (c.closed_at is None or c.closed_at >= secret.found_at)
                and (secret.closed_at is None or c.opened_at <= secret.closed_at)
            ),
            None,
        )
        return CaseRef.model_validate(own) if own is not None else None

    out = []
    for s in secrets:
        credential = credentials.get(s.credential_id) if s.credential_id else None
        alive = s.status in ("open", "rotating")
        out.append(
            SecretRow(
                id=s.id,
                rule=s.rule,
                name=rule_name(s.rule),
                provider=s.provider,
                mask=s.mask,
                probability=chance(s.probability),
                verdict=s.verdict,  # type: ignore[arg-type]
                status=s.status,  # type: ignore[arg-type]
                is_public=s.is_public,
                repository=repos[s.repo_id].name,
                path=s.path,
                author=s.author,
                leaked_at=s.leaked_at,
                found_at=s.found_at,
                closed_at=s.closed_at,
                places=places.get(s.id, 0),
                credential=CredentialRef.model_validate(credential) if credential else None,
                case=case_for(s),
                log_odds=round(credential.log_odds, 2) if credential and alive else None,
            )
        )
    return out


async def list_secrets(
    session: AsyncSession,
    ws: Workspace,
    *,
    view: str,
    q: str,
    public: bool | None,
    page: int,
    page_size: int,
) -> SecretsOut:
    base = (
        select(Secret)
        .join(Repo, Repo.id == Secret.repo_id)
        .outerjoin(Credential, Credential.id == Secret.credential_id)
        .where(Secret.workspace_id == ws.id)
    )
    if q:
        base = base.where(_search(q))
    if public is not None:
        base = base.where(Secret.is_public.is_(public))
    counted = [
        func.count().filter(where) if where is not None else func.count()
        for where in VIEWS.values()
    ]
    numbers = (await session.execute(base.with_only_columns(*counted))).one()
    counts = dict(zip(VIEWS, numbers, strict=True))
    where = VIEWS[view]
    rows = await session.scalars(
        (base.where(where) if where is not None else base)
        .order_by(Secret.found_at.desc(), Secret.leaked_at.desc(), Secret.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return SecretsOut(
        items=await secret_rows(session, rows.all()),
        total=counts[view],
        page=page,
        page_size=page_size,
        counts=SecretCounts(**counts),
    )


async def secret_detail(
    session: AsyncSession, settings: Settings, ws: Workspace, secret: Secret
) -> SecretDetail:
    places = await session.execute(
        select(Occurrence, Repo.name)
        .join(Repo, Repo.id == Occurrence.repo_id)
        .where(Occurrence.secret_id == secret.id)
        .order_by(Occurrence.at, Occurrence.path, Occurrence.line)
        .limit(MAX_PLACES)
    )
    occurrences = [
        OccurrenceOut(
            repository=name,
            path=o.path,
            line=o.line,
            sha=o.sha,
            author=o.author,
            at=o.at,
            still_there=o.still_there,
            excerpt=o.excerpt,
        )
        for o, name in places
    ]
    (row,) = await secret_rows(session, [secret])
    key = await session.get(Credential, secret.credential_id) if secret.credential_id else None
    return SecretDetail(
        **dict(row),
        reasons=reasons_out(secret.reasons),
        facts=facts_out(secret.facts),
        layers=layers_out(secret.layers),
        regex_hit=secret.regex_hit,
        entropy_hit=secret.entropy_hit,
        occurrences=occurrences,
        credential_detail=await credential_detail(session, settings, ws, key) if key else None,
    )


async def set_verdict(
    session: AsyncSession,
    settings: Settings,
    ws: Workspace,
    secret_id: uuid.UUID,
    verdict: str,
    by: str,
) -> Secret:
    """A person overrules the classifier."""
    desk = await Desk.open(session, ws, settings)
    secret = await session.get_one(Secret, secret_id, populate_existing=True)
    now = workspace_now(ws)
    if secret.status == "revoked":
        raise Conflict("ALREADY_REVOKED", "This secret is dead already. There is nothing to judge.")
    case = desk.case_of(secret=secret)
    await record(
        session,
        ws,
        by,
        "verdict.changed",
        f"{secret.mask}: {verdict.replace('_', ' ')}",
        at=now,
        data={"secret": str(secret.id), "verdict": verdict, "before": secret.verdict},
    )
    if verdict == "false_alarm":
        secret.status, secret.closed_at = "false_alarm", now
        # A stranger on the key is a reason of its own to keep the case.
        if case is not None and case.alarm_at is None:
            await desk.close(case, "false_alarm", by, now)
    else:
        secret.verdict, secret.status, secret.closed_at = "leak", "open", None
        if case is None:
            await _open_case(session, desk, secret, now)
    await desk.finish()
    return secret


async def _open_case(session: AsyncSession, desk: Desk, secret: Secret, now: datetime) -> None:
    place = await session.scalar(
        select(Occurrence)
        .where(Occurrence.secret_id == secret.id)
        .order_by(Occurrence.at.desc())
        .limit(1)
    )
    assert place is not None
    await session.flush()
    await desk.leak_found(secret, place, await session.get_one(Repo, place.repo_id), now)
