"""The demo data: 20 weeks of a fictional company, "Falaj Delivery".

Nothing is made up here except the company itself: every commit is scanned by the real scanner and
every hour is read by the real alarm, with the same code that runs live. For the first weeks nobody
watched; then Kashif was installed and read the whole history on one day.
"""

import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import structlog
from sqlalchemy import CursorResult, delete, func, select, text

from app.core.config import Settings
from app.core.db import Database
from app.core.security import hash_password
from app.core.timeutil import utcnow
from app.engine.evidence import new_state
from app.modules.auth.models import User
from app.modules.auth.service import color_for
from app.modules.decoys.models import Decoy
from app.modules.incidents.desk import Desk, fingerprint_of
from app.modules.leaks.models import Repo
from app.modules.threats.models import Credential
from app.modules.workspaces.models import Membership, Role, Workspace
from app.modules.workspaces.service import create_workspace, fingerprint_key
from app.scanner.kashif import mask_of
from app.seed.status import SeedStatus
from app.sim import company as co
from app.sim.live import LiveCompany, push_leak
from app.sim.models import SimState
from app.sim.world import SEED, key_value, new_story

log = structlog.get_logger("seed")
PASSWORD = "Demo@123"  # public demo login
DEMO_USERS = (
    ("owner@kashif.demo", "Noor Al Amiri", Role.OWNER),
    ("analyst@kashif.demo", "Omar Haddad", Role.ANALYST),
    ("viewer@kashif.demo", "Sara Nasser", Role.VIEWER),
)
DECOYS = (
    ("Old wiki password", "database", "Wiki page “Servers”, at the bottom", False),
    ("Backup robot", "api", "support-tools/.env.old", False),
    ("Partner key", "api", "falaj-sdk-js/config/partners.env", True),
)

# Hours before the end, the key (None: one that the vault does not know), in public?
LAST_LEAKS: tuple[tuple[float, str | None, bool], ...] = (
    (2.6, "orders-db", False),
    (1.2, None, True),
    (0.5, "monitoring", False),
)


async def seed_if_empty(
    db: Database, settings: Settings, company: LiveCompany, status: SeedStatus
) -> None:
    async with db.session() as session:
        if await session.scalar(select(func.count()).select_from(User)):
            status.state, status.percent = "done", 100
            return
    status.state = "running"
    try:
        await seed(db, settings, company, status)
    except Exception:
        status.state = "failed"
        raise
    status.state, status.step, status.percent = "done", "", 100


async def remove_demo(db: Database) -> bool:
    """Delete the simulated company and the demo accounts. Real workspaces and accounts stay."""
    async with db.session() as session, session.begin():
        gone = await session.execute(delete(Workspace).where(Workspace.is_simulated.is_(True)))
        emails = [email for email, _, _ in DEMO_USERS]
        await session.execute(delete(User).where(User.email.in_(emails)))
        return bool(cast(CursorResult[Any], gone).rowcount)


def first_monday(now: datetime, weeks: int, offset_minutes: int) -> datetime:
    """Midnight of a Monday, local time, so many weeks before this week."""
    local = now + timedelta(minutes=offset_minutes)
    midnight = datetime(local.year, local.month, local.day, tzinfo=UTC)
    monday = midnight - timedelta(days=local.weekday() + 7 * weeks)
    return monday - timedelta(minutes=offset_minutes)


async def seed(
    db: Database,
    settings: Settings,
    company: LiveCompany,
    status: SeedStatus,
    *,
    now: datetime | None = None,
    random_seed: int = SEED,
) -> uuid.UUID:
    now = now or utcnow()
    start = first_monday(now, settings.seed_weeks, 240)
    installed = start + timedelta(weeks=settings.install_weeks, hours=10)
    status.step = "company"
    async with db.session() as session, session.begin():
        ws = await create_workspace(
            session,
            settings,
            name=co.NAME,
            is_simulated=True,
            clock_at=start,
            installed_at=installed,
        )
        for email, name, role in DEMO_USERS:
            user = User(
                email=email,
                name=name,
                password_hash=hash_password(PASSWORD, settings),
                color=color_for(email),
            )
            session.add(user)
            await session.flush()
            session.add(Membership(workspace_id=ws.id, user_id=user.id, role=role))
        for spec in co.REPOS:
            session.add(
                Repo(
                    workspace_id=ws.id,
                    name=spec.name,
                    is_public=spec.is_public,
                    language=spec.language,
                    team=spec.team,
                )
            )
        secret_key = fingerprint_key(ws, settings)
        for key in co.KEYS:
            value = key_value(random_seed, key.key, 1)
            session.add(
                Credential(
                    workspace_id=ws.id,
                    key=key.key,
                    name=key.name,
                    rule=key.rule,
                    provider=key.provider,
                    team=key.team,
                    environment=key.environment,
                    fingerprint=fingerprint_of(key.rule, value, secret_key),
                    mask=mask_of(value),
                    can_overlap=key.can_overlap,
                    watch=new_state(),
                )
            )
        tokens = random.SystemRandom()
        for name, kind, place, public in DECOYS:
            session.add(
                Decoy(
                    workspace_id=ws.id,
                    name=name,
                    kind=kind,
                    place=place,
                    token=f"{tokens.getrandbits(128):032x}",
                    is_public_demo=public,
                    created_by=DEMO_USERS[1][1],
                    created_at=installed + timedelta(days=2),
                )
            )
        session.add(
            SimState(workspace_id=ws.id, seed=random_seed, start_at=start, story=new_story())
        )
        workspace_id = ws.id

    status.step = "history"
    days = (now - start - timedelta(hours=LAST_LEAKS[0][0])).days
    for day in range(1, days + 1):
        await company.advance_to(workspace_id, start + timedelta(days=day), announce=False)
        status.percent = 2 + round(95 * day / days)
    # Somebody who opens the demo should find work: these three are still open at that moment.
    status.step = "today"
    for hours, leaked, public in LAST_LEAKS:
        at = now - timedelta(hours=hours)
        await company.advance_to(workspace_id, at, live=True, announce=False)
        async with db.session() as session, session.begin():
            ws = await session.get_one(Workspace, workspace_id)
            desk = await Desk.open(session, ws, settings)
            if leaked is None or desk.case_of(credential=desk.by_key[leaked]) is None:
                await push_leak(desk, at, leaked, public=public)
            await desk.finish(announce=False)
    await company.advance_to(workspace_id, now, live=True, announce=False)
    async with db.session() as session, session.begin():
        await session.execute(text("UPDATE sim_state SET ticked_at = NULL"))
    async with db.session() as session:
        await session.execute(text("ANALYZE"))
        await session.commit()
    log.info("seeded", days=days)
    return workspace_id
