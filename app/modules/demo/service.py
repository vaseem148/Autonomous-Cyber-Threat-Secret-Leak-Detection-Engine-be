"""The clock of the demo company, and attacks that visitors may start.

An attack changes the story of the simulation and nothing else. Kashif is not told: it has to find
out in the same way as always."""

import random
import uuid
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import AppError, Conflict
from app.core.jobs import enqueue
from app.core.realtime import publish
from app.core.schemas import Text
from app.modules.audit.service import record
from app.modules.auth.deps import CurrentUser
from app.modules.demo.schemas import AttackOut, ClockOut, ScenarioOut
from app.modules.incidents.desk import Desk
from app.modules.workspaces.access import require_workspace, workspace_now
from app.modules.workspaces.models import Role, Workspace
from app.services import Services
from app.sim import company as co
from app.sim.live import push_leak
from app.sim.models import SimState
from app.sim.world import add_theft, make_move

ADVANCE_JOB = "demo.advance"
SCENARIOS = [
    ScenarioOut(
        key="public_leak",
        title=Text(en="A key in a public repository", ar="مفتاح في مستودع عام"),
        detail=Text(
            en="A developer pushes the key for card payments to a public repository. A bot finds "
            "it within minutes. You decide what happens to the key.",
            ar="مطور يرفع مفتاح مدفوعات البطاقات إلى مستودع عام. يجده برنامج آلي خلال دقائق. "
            "أنت تقرر ماذا يحدث للمفتاح.",
        ),
    ),
    ScenarioOut(
        key="quiet_thief",
        title=Text(en="A quiet thief", ar="لص هادئ"),
        detail=Text(
            en="Somebody has a copy of a database password and reads a little every hour. Nothing "
            "in the code gives it away. Only the way the key is used does.",
            ar="لدى شخص نسخة من كلمة مرور قاعدة بيانات ويقرأ القليل كل ساعة. لا شيء في الشيفرة "
            "يكشفه، بل طريقة استخدام المفتاح فقط.",
        ),
    ),
    ScenarioOut(
        key="false_trail",
        title=Text(en="A false trail", ar="أثر مضلل"),
        detail=Text(
            en="A colleague works from home and uses a key there for the first time. It looks a "
            "little like a theft. Watch whether Kashif stays calm.",
            ar="زميل يعمل من المنزل ويستخدم مفتاحا هناك لأول مرة. يشبه الأمر السرقة قليلا. "
            "راقب هل يبقى كاشف هادئا.",
        ),
    ),
]
KEYS_FOR = {
    "public_leak": ("payments-stripe", "sendgrid-mail", "maps", "aws-photos"),
    "quiet_thief": ("orders-replica", "couriers-db", "warehouse-db", "support-admin"),
    "false_trail": ("aws-documents", "gcp-analytics", "aws-exports", "slack-bot"),
}


async def demo_of(
    session: AsyncSession, workspace_id: uuid.UUID, user: CurrentUser, minimum: Role
) -> tuple[Workspace, SimState]:
    ws, _ = await require_workspace(session, workspace_id, user.id, minimum)
    state = await session.get(SimState, ws.id)
    if state is None:
        raise AppError("NOT_A_DEMO", "Only the demo company has a clock to move", 409)
    return ws, state


def day_of(ws: Workspace, state: SimState) -> int:
    return (workspace_now(ws) - state.start_at).days


def clock_out(ws: Workspace, state: SimState, settings: Settings) -> ClockOut:
    return ClockOut(
        clock=workspace_now(ws),
        running=state.running,
        speed=settings.sim_speed,
        day=day_of(ws, state),
        last_day=settings.sim_max_days,
    )


def _ended() -> Conflict:
    return Conflict("DEMO_END", "The demo ends here. Seed it again to start over.")


async def advance(
    services: Services, workspace_id: uuid.UUID, user: CurrentUser, days: int
) -> ClockOut:
    async with services.db.session() as session, session.begin():
        ws, state = await demo_of(session, workspace_id, user, Role.ANALYST)
        if day_of(ws, state) + days > services.settings.sim_max_days:
            raise _ended()
        until = workspace_now(ws) + timedelta(days=days)
        queued = await enqueue(
            session,
            ADVANCE_JOB,
            {"workspaceId": str(ws.id), "until": until.isoformat()},  # a retry goes no further
            dedupe_key=f"advance:{ws.id}",
            max_attempts=3,
        )
        if not queued:
            raise Conflict("ALREADY_MOVING", "The clock is being moved right now")
        return clock_out(ws, state, services.settings)


async def set_running(
    services: Services, workspace_id: uuid.UUID, user: CurrentUser, *, running: bool
) -> ClockOut:
    async with services.db.session() as session, session.begin():
        ws, state = await demo_of(session, workspace_id, user, Role.ANALYST)
        await session.refresh(state, with_for_update=True)
        if running and day_of(ws, state) >= services.settings.sim_max_days:
            raise _ended()
        state.running, state.ticked_at = running, None
        await publish(session, ws.id, {"type": "demo.running", "running": running})
        return clock_out(ws, state, services.settings)


async def attack(
    services: Services, workspace_id: uuid.UUID, user: CurrentUser, scenario: str
) -> AttackOut:
    async with services.db.session() as session, session.begin():
        ws, _ = await demo_of(session, workspace_id, user, Role.ANALYST)
        desk = await Desk.open(session, ws, services.settings)
        assert desk.state is not None
        if day_of(ws, desk.state) >= services.settings.sim_max_days:
            raise _ended()
        busy = {c.credential_id for c in desk.cases.values()}
        free = [
            k
            for k in KEYS_FOR[scenario]
            if desk.by_key[k].id not in busy and desk.by_key[k].status == "active"
        ]
        if not free:
            raise Conflict("ALL_BUSY", "These keys have open cases. Decide one of them first.")
        key, now = free[0], workspace_now(ws)
        hour = desk.hours(now)
        if scenario == "public_leak":
            await _public_leak(desk, key, now)
        elif scenario == "quiet_thief":
            add_theft(
                desk.state.story,
                key=key,
                generation=desk.by_key[key].generation,
                start=hour + 0.2,
                style="quiet",
                network="home",
                via="other",
                abroad=True,  # a visitor wants to see the alarm, not the one thief who gets away
            )
        else:
            rng = random.Random(f"trail:{hour}")
            move = make_move(rng, co.KEY_BY_NAME[key], hour + 0.2, "home", f"net-v{round(hour)}")
            desk.state.story["moves"].append({**move, "clumsy_until": 0.0, "looks": 0.02})
        if not desk.state.running:
            desk.state.running = True
            await publish(session, ws.id, {"type": "demo.running", "running": True})
        title = next(s.title for s in SCENARIOS if s.key == scenario)
        name = desk.by_key[key].name
        await record(session, ws, user.name, "attack.started", f"{title.en}: {name}", at=now)
        await desk.finish()
        return AttackOut(text=_told(scenario, name), credential=name)


async def _public_leak(desk: Desk, key: str, now: datetime) -> None:
    """A bot reads the commit soon after it was pushed."""
    assert desk.state is not None
    generation = desk.by_key[key].generation
    desk.held.add(desk.by_key[key].id)  # this one is left to the visitor
    await push_leak(desk, now, key, public=True)
    add_theft(
        desk.state.story,
        key=key,
        generation=generation,
        start=desk.hours(now) + 0.6,
        style="smash",
        network="hosting",
        via="leak",
    )


def _told(scenario: str, name: str) -> Text:
    if scenario == "public_leak":
        return Text(
            en=f"The key “{name}” is in a public repository now. A bot will find it in about half "
            "an hour of the demo's time, which is 18 seconds.",
            ar=f"المفتاح “{name}” موجود الآن في مستودع عام. سيجده برنامج آلي بعد نحو نصف ساعة من "
            "وقت العرض، أي 18 ثانية.",
        )
    if scenario == "quiet_thief":
        return Text(
            en=f"Somebody has a copy of “{name}” and starts in a few seconds. Watch its line.",
            ar=f"لدى شخص نسخة من “{name}” وسيبدأ بعد ثوان. راقب خطه.",
        )
    return Text(
        en=f"A colleague starts to use “{name}” from home. The line rises, but should stay below "
        "the alarm.",
        ar=f"زميل يبدأ باستخدام “{name}” من المنزل. يرتفع الخط، لكن يجب أن يبقى تحت الإنذار.",
    )
