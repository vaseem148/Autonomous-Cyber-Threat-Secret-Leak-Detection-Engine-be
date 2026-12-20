"""Decoys: credentials that open nothing and tell Kashif when somebody tries them.

All of them lead to one address of this API. The only thing that is kept about a caller is the
address without its last part, the program's name and the time."""

import ipaddress
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import structlog
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import Conflict, NotFound
from app.core.realtime import publish
from app.core.schemas import Text
from app.modules.audit.service import record
from app.modules.decoys.models import Decoy, DecoyHit
from app.modules.decoys.schemas import DecoyIn, DecoyOut, HitOut
from app.modules.incidents import words
from app.modules.incidents.desk import Desk
from app.modules.incidents.models import Incident, IncidentEvent
from app.modules.public.schemas import LeakPageOut, UseOut
from app.modules.workspaces.access import workspace_now
from app.modules.workspaces.models import Workspace
from app.services import Services

log = structlog.get_logger("decoys")
MAX_DECOYS = 40
KEEP_HITS = 200
MAX_STEPS = 60  # sentences in one case; somebody who hammers on a decoy adds nothing new
BROWSERS = (
    ("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
    ("Safari/", "Safari"), ("curl/", "curl"), ("Wget/", "wget"), ("python", "Python"),
    ("Go-http", "Go"), ("node", "Node.js"), ("axios", "axios"), ("Postman", "Postman"),
)  # fmt: skip
SYSTEMS = (
    ("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"),
    ("Mac OS X", "a Mac"), ("Linux", "Linux"),
)  # fmt: skip


def network_of(address: str) -> str:
    """The address without its last part, which is enough to see where somebody came from."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is None:
            return ":".join(ip.exploded.split(":")[:3]) + "::"
        ip = ip.ipv4_mapped
    return str(ip).rsplit(".", 1)[0] + ".x"


def program_of(agent: str) -> str:
    """ "Chrome on Windows" instead of a hundred characters that nobody reads."""
    browser = next((name for mark, name in BROWSERS if mark in agent), "")
    system = next((name for mark, name in SYSTEMS if mark in agent), "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "an unknown program"


def snippet_of(decoy: Decoy, settings: Settings) -> str:
    """Text to leave somewhere. It is a real address, so a thief who tries it is noticed."""
    address = f"{settings.api_url}/api/trap/{decoy.token}"
    if decoy.kind == "database":
        return f"# Nightly copy\nBACKUP_URL={address}/latest.sql.gz\nBACKUP_USER=backup"
    if decoy.kind == "webhook":
        return f"ALERTS_WEBHOOK_URL={address}/hook"
    return f"PARTNER_API_URL={address}\nPARTNER_API_KEY=falaj_live_{decoy.token}"


def _out(decoy: Decoy, settings: Settings) -> DecoyOut:
    return DecoyOut(
        id=decoy.id,
        name=decoy.name,
        kind=decoy.kind,  # type: ignore[arg-type]
        place=decoy.place,
        snippet=snippet_of(decoy, settings),
        is_public_demo=decoy.is_public_demo,
        created_by=decoy.created_by,
        created_at=decoy.created_at,
        hits=decoy.hits,
        last_hit_at=decoy.last_hit_at,
    )


# -- for members -----------------------------------------------------------------------------------


async def list_decoys(session: AsyncSession, settings: Settings, ws: Workspace) -> list[DecoyOut]:
    rows = await session.scalars(
        select(Decoy).where(Decoy.workspace_id == ws.id).order_by(Decoy.created_at, Decoy.name)
    )
    return [_out(decoy, settings) for decoy in rows]


async def create(
    session: AsyncSession, settings: Settings, ws: Workspace, data: DecoyIn, by: str
) -> DecoyOut:
    count = await session.scalar(
        select(func.count()).select_from(Decoy).where(Decoy.workspace_id == ws.id)
    )
    if (count or 0) >= MAX_DECOYS:
        raise Conflict("TOO_MANY_DECOYS", "Remove a decoy that you no longer need first.")
    decoy = Decoy(
        workspace_id=ws.id,
        name=data.name,
        kind=data.kind,
        place=data.place,
        token=secrets.token_hex(16),
        created_by=by,
        created_at=workspace_now(ws),
        hits=0,
    )
    session.add(decoy)
    await session.flush()
    await record(session, ws, by, "decoy.created", data.name)
    return _out(decoy, settings)


async def remove(session: AsyncSession, ws: Workspace, decoy: Decoy, by: str) -> None:
    if ws.is_simulated and ws.installed_at and decoy.created_at < ws.installed_at + SEEDED:
        raise Conflict("DEMO_ONLY", "The decoys of the demo stay. You can remove your own ones.")
    name = decoy.name
    await session.execute(delete(Incident).where(Incident.decoy_id == decoy.id))
    await session.delete(decoy)
    await record(session, ws, by, "decoy.removed", name)


SEEDED = timedelta(days=3)  # after the installation; what is older was placed by the demo itself


async def hits(session: AsyncSession, decoy: Decoy) -> list[HitOut]:
    rows = await session.scalars(
        select(DecoyHit).where(DecoyHit.decoy_id == decoy.id).order_by(DecoyHit.id.desc()).limit(50)
    )
    return [HitOut.model_validate(row) for row in rows]


# -- for everybody ---------------------------------------------------------------------------------


async def leak_page(session: AsyncSession) -> LeakPageOut:
    """The public file of the demo company with the key that everybody may try."""
    row = (
        await session.execute(
            select(Decoy, Workspace)
            .join(Workspace, Workspace.id == Decoy.workspace_id)
            .where(Decoy.is_public_demo.is_(True), Workspace.is_simulated.is_(True))
            .limit(1)
        )
    ).one_or_none()
    if row is None:
        raise NotFound("Demo")
    decoy, ws = row
    today = await session.scalar(
        select(func.count()).where(
            DecoyHit.decoy_id == decoy.id, DecoyHit.at >= workspace_now(ws) - timedelta(days=1)
        )
    )
    text = "\n".join(
        (
            "# Settings for the connection to our delivery partners.",
            "# TODO: move this to the settings store before the release",
            "",
            "PARTNER_API_URL=https://partners.falaj.example/v2",
            "PARTNER_TIMEOUT_SECONDS=20",
            f"PARTNER_API_KEY=falaj_live_{decoy.token}",
            "PARTNER_RETRIES=3",
        )
    )
    return LeakPageOut(
        repository="falaj-sdk-js",
        path="config/partners.env",
        text=text,
        token=decoy.token,
        used_today=today or 0,
    )


@dataclass(frozen=True)
class Sprung:
    at: datetime
    network: str
    program: str
    case: Incident
    steps: list[Text]


async def sprung(
    services: Services, token: str, address: str, agent: str, method: str
) -> Sprung | None:
    """Somebody used a decoy. Unknown tokens change nothing, and the caller cannot tell."""
    async with services.db.session() as session, session.begin():
        decoy = await session.scalar(select(Decoy).where(Decoy.token == token))
        if decoy is None:
            return None
        ws = await session.get_one(Workspace, decoy.workspace_id)
        desk = await Desk.open(session, ws, services.settings)
        await session.refresh(decoy, with_for_update=True)
        now, network, program = workspace_now(ws), network_of(address), program_of(agent)
        case = next((c for c in desk.cases.values() if c.decoy_id == decoy.id), None)
        again = case is not None
        if case is None:
            case = desk.new_case("decoy", now, "high", decoy_id=decoy.id)
            await session.flush()
        steps = [
            words.decoy_used(decoy.name, network, program, again),
            words.DECOY_HARMLESS,
            words.decoy_place(decoy.place),
        ]
        told = await session.scalar(
            select(func.count()).where(IncidentEvent.incident_id == case.id)
        )
        if (told or 0) < MAX_STEPS:
            for number, step in enumerate(steps[:1] if again else steps):
                kind = "decoy" if number == 0 else "facts"
                desk.tell(case, now + timedelta(milliseconds=number), kind, step, network=network)
        if not again:
            desk.report(case, "case.opened", now, decoy=decoy.name, network=network)
        decoy.hits, decoy.last_hit_at = decoy.hits + 1, now
        session.add(
            DecoyHit(decoy_id=decoy.id, at=now, network=network, agent=program, method=method[:8])
        )
        await session.flush()
        if decoy.hits % 20 == 0:
            await _forget_old_hits(session, decoy.id)
        await publish(
            session,
            ws.id,
            {"type": "decoy.hit", "name": decoy.name, "network": network, "number": case.number},
        )
        await desk.finish()
        log.info("decoy_used", decoy=str(decoy.id))
        return Sprung(now, network, program, case, steps)


async def _forget_old_hits(session: AsyncSession, decoy_id: uuid.UUID) -> None:
    newest = (
        select(DecoyHit.id)
        .where(DecoyHit.decoy_id == decoy_id)
        .order_by(DecoyHit.id.desc())
        .limit(KEEP_HITS)
    )
    await session.execute(
        delete(DecoyHit).where(DecoyHit.decoy_id == decoy_id, DecoyHit.id.not_in(newest))
    )


async def use_and_tell(
    services: Services, token: str, address: str, agent: str, method: str
) -> UseOut:
    """The same as calling the address, but the caller gets to see what Kashif noticed."""
    start = time.perf_counter()
    async with services.db.session() as session:
        public = await session.scalar(select(Decoy.is_public_demo).where(Decoy.token == token))
    if not public:  # only the decoy of the public page talks about itself
        raise NotFound("Key")
    result = await sprung(services, token, address, agent, method)
    if result is None:
        raise NotFound("Key")
    return UseOut(
        at=result.at,
        noticed_ms=round((time.perf_counter() - start) * 1000, 1),
        network=result.network,
        browser=result.program,
        case_id=result.case.id,
        case_number=result.case.number,
        steps=result.steps,
    )
