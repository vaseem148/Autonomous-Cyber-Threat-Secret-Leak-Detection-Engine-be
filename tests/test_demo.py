"""The simulated company: four weeks of history made by the real engines, then attacks on it.

The company lives in a database of its own and is built once for all tests in this file. They run in
order and use different keys, so none of them needs the result of another one."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, text

from app.core.db import resolve_database_url
from app.main import create_app
from app.modules.incidents.models import Incident
from app.modules.leaks.models import Secret
from app.modules.threats.models import Actor, Credential, UsageHour
from app.modules.workspaces.models import Workspace
from app.seed.runner import DEMO_USERS, PASSWORD, seed
from app.services import Services
from app.sim.company import KEYS
from app.sim.models import SimState
from app.sim.world import World, key_value

from .conftest import make_settings

NOW = datetime(2026, 6, 17, 7, 0, tzinfo=UTC)  # a Wednesday, 11:00 at the company
TICK = timedelta(minutes=4)


@dataclass
class Demo:
    app: FastAPI
    id: uuid.UUID
    owner: httpx.AsyncClient
    analyst: httpx.AsyncClient
    viewer: httpx.AsyncClient

    @property
    def services(self) -> Services:
        services: Services = self.app.state.services
        return services

    async def get(self, path: str) -> Any:
        url = path if path.startswith("/api") else f"/api/workspaces/{self.id}{path}"
        answer = await self.analyst.get(url)
        assert answer.status_code == 200, (path, answer.text)
        return answer.json()

    async def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("/api") else f"/api/workspaces/{self.id}{path}"
        answer = await self.analyst.post(url, json=body or {})
        assert answer.status_code == 200, (path, answer.text)
        return answer.json()

    async def clock(self) -> datetime:
        return datetime.fromisoformat((await self.get("/demo"))["clock"])

    async def wait(self, span: timedelta, *, step: timedelta = TICK) -> None:
        """Let the live clock tick, as it does while a dashboard is open."""
        at = await self.clock()
        end = at + span
        while at < end:
            at = min(at + step, end)
            await self.services.company.advance_to(self.id, at, live=True)

    async def key(self, name: str) -> dict[str, Any]:
        rows = await self.get("/credentials")
        return dict(next(r for r in rows if r["name"] == name))

    async def case(self, number: int) -> dict[str, Any]:
        rows = (await self.get("/cases?status=all&pageSize=100"))["items"]
        row = next(r for r in rows if r["number"] == number)
        return dict(await self.get(f"/api/cases/{row['id']}"))


@pytest.fixture(scope="module")
async def demo(database_url: str) -> AsyncIterator[Demo]:
    admin = resolve_database_url(make_settings(database_url)).asyncpg
    connection = await asyncpg.connect(admin)
    await connection.execute("DROP DATABASE IF EXISTS kashif_demo WITH (FORCE)")
    await connection.execute("CREATE DATABASE kashif_demo")
    await connection.close()
    own = urlunsplit(urlsplit(database_url)._replace(path="/kashif_demo"))
    settings = make_settings(own, seed_weeks=4, install_weeks=1)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        services: Services = app.state.services
        workspace = await seed(
            services.db, settings, services.company, services.seed, now=NOW, random_seed=20261
        )
        clients = []
        for email, _, _ in DEMO_USERS:
            client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://testserver"
            )
            login = await client.post(
                "/api/auth/login", json={"email": email, "password": PASSWORD}
            )
            client.headers["Authorization"] = f"Bearer {login.json()['accessToken']}"
            clients.append(client)
        yield Demo(app, workspace, *clients)
        for client in clients:
            await client.aclose()


async def test_the_history_is_complete_and_every_page_answers(demo: Demo) -> None:
    live = await demo.get("/live")
    assert len(live["credentials"]) == 36 and live["numbers"]["commitsScanned"] > 400
    assert live["numbers"]["medianHoursAfter"] < live["numbers"]["medianHoursBefore"]
    assert datetime.fromisoformat(live["clock"]) == NOW
    assert (await demo.get("/audit/check"))["ok"] is True
    cases = await demo.get("/cases?status=all")
    assert cases["counts"]["closed"] > 5 and cases["counts"]["waiting"] >= 1
    for path in ("/secrets?view=all", "/decoys", "/policy", "/members", "/audit"):
        assert await demo.get(path), path
    # A calm wall: most keys show no evidence at all.
    odds = [c["logOdds"] for c in live["credentials"]]
    assert sum(o > 0.05 for o in odds) < 15 and max(odds) < live["alarmLine"]


async def test_no_value_of_a_key_is_stored_anywhere(demo: Demo) -> None:
    """The simulation can compute the real values again. Search the whole database for them."""
    async with demo.services.db.session() as session:
        state = await session.get_one(SimState, demo.id)
        values = [
            key_value(state.seed, key.key, generation) for key in KEYS for generation in (1, 2)
        ]
        dump = ""
        for table in ("secrets", "occurrences", "credentials", "incident_events", "audit_log"):
            rows = await session.execute(text(f"SELECT row_to_json(t)::text FROM {table} t"))
            dump += "\n".join(str(r[0]) for r in rows)
    assert len(dump) > 100_000
    assert [v for v in values if v in dump] == []


async def test_the_truth_grades_the_scanner_the_alarms_and_the_decisions(demo: Demo) -> None:
    grades = await demo.get("/accuracy")
    scanner = {m["key"]: m for m in grades["scanner"]["methods"]}
    assert scanner["kashif"]["precision"] > 2 * scanner["patterns"]["precision"]
    assert scanner["kashif"]["recall"] >= scanner["patterns"]["recall"]
    alarms = {m["key"]: m for m in grades["alarms"]["methods"]}
    assert alarms["kashif"]["falseAlarmsPerMonth"] < alarms["new_network"]["falseAlarmsPerMonth"]
    costs = {m["key"]: m["total"] for m in grades["decisions"]["methods"]}
    assert costs["kashif"] <= costs["at_once"] and costs["kashif"] < costs["ticket"]


async def test_a_leak_in_public_is_found_a_thief_comes_and_is_locked_out(demo: Demo) -> None:
    told = await demo.post("/demo/attack", {"scenario": "public_leak"})
    name = told["credential"]
    before = await demo.key(name)
    number = before["caseNumber"]
    case = await demo.case(number)
    assert case["isPublic"] and case["status"] == "waiting" and case["alarmAt"] is None

    await demo.wait(timedelta(minutes=90))
    case = await demo.case(number)
    assert case["severity"] == "critical" and case["alarmAt"] is not None
    alarm = datetime.fromisoformat(case["alarmAt"])
    assert alarm - datetime.fromisoformat(case["openedAt"]) < timedelta(minutes=75)
    assert (await demo.key(name))["logOdds"] > (await demo.get("/live"))["alarmLine"]

    await demo.post(f"/api/cases/{case['id']}/decide", {"kind": "revoke"})
    await demo.wait(timedelta(minutes=70))
    done = await demo.case(number)
    assert done["status"] == "closed" and done["decidedBy"] == "Omar Haddad"
    said = " ".join(e["text"]["en"] for e in done["events"])
    assert "locked out" in said and "tried the old key" in said
    after = await demo.key(name)
    assert after["mask"] != before["mask"] and after["logOdds"] == 0 and after["caseId"] is None


async def test_a_quiet_thief_is_heard_and_a_colleague_at_home_is_not(demo: Demo) -> None:
    thief = (await demo.post("/demo/attack", {"scenario": "quiet_thief"}))["credential"]
    trail = (await demo.post("/demo/attack", {"scenario": "false_trail"}))["credential"]
    line = (await demo.get("/live"))["alarmLine"]
    highest = 0.0
    for _ in range(12):
        await demo.wait(timedelta(minutes=30), step=timedelta(minutes=15))
        highest = max(highest, (await demo.key(trail))["logOdds"])
    assert 0 < highest < line
    async with demo.services.db.session() as session:
        caught = await session.scalar(
            select(Incident.id)
            .join(Credential, Credential.id == Incident.credential_id)
            .where(Credential.name == thief, Incident.alarm_at > NOW)
        )
    assert caught is not None


async def test_no_call_is_lost_or_counted_twice_by_the_ticking_clock(demo: Demo) -> None:
    """Hours that were read in pieces have the same numbers as the story of the simulation."""
    start = (await demo.clock()).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    await demo.wait(timedelta(hours=3, minutes=7), step=timedelta(minutes=7))
    async with demo.services.db.session() as session:
        state = await session.get_one(SimState, demo.id)
        world = World(state.seed, state.story)
        for hour in (start, start + timedelta(hours=1)):
            number = round((hour - state.start_at) / timedelta(hours=1))
            stored = (
                await session.execute(
                    select(func.sum(UsageHour.calls), func.sum(UsageHour.denied))
                    .join(Actor, Actor.id == UsageHour.actor_id)
                    .where(UsageHour.hour == hour, Actor.kind == "service")
                )
            ).one()
            expected = [u for u in world.uses(number) if u.ours]
            assert stored[0] == sum(u.calls for u in expected)
            assert stored[1] == sum(u.denied for u in expected)


async def test_two_clocks_at_once_move_the_company_once(demo: Demo) -> None:
    at = await demo.clock()
    target = at + timedelta(minutes=30)
    company = demo.services.company
    await asyncio.gather(*(company.advance_to(demo.id, target, live=True) for _ in range(4)))
    assert await demo.clock() == target
    assert (await demo.get("/audit/check"))["ok"] is True


async def test_visitors_cannot_spoil_the_demo(demo: Demo) -> None:
    workspace = f"/api/workspaces/{demo.id}"
    for method, path, body in (
        ("POST", "/keys", {"name": "mine"}),
        ("PUT", "/webhook", {"url": "https://hooks.example/x"}),
        ("PUT", "/policy", {**(await demo.get("/policy")), "revokeAlone": False}),
        ("PATCH", "", {"name": "Spoiled"}),
        ("POST", "/members", {"email": "somebody@example.com", "role": "viewer"}),
    ):
        refused = await demo.owner.request(method, workspace + path, json=body)
        assert refused.status_code == 409, (path, refused.text)
        assert refused.json()["error"]["code"] == "DEMO_ONLY"
    decoy = (await demo.get("/decoys"))[0]
    assert (await demo.owner.delete(f"/api/decoys/{decoy['id']}")).status_code == 409
    for path in ("/demo/attack", "/demo/advance", "/demo/running"):
        body = {"scenario": "quiet_thief", "days": 1, "running": True}
        assert (await demo.viewer.post(workspace + path, json=body)).status_code == 403


async def test_the_key_on_the_public_page_rings_the_bell(demo: Demo) -> None:
    anybody = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=demo.app), base_url="http://testserver"
    )
    page = (await anybody.get("/api/leak")).json()
    assert page["token"] in page["text"]
    used = (await anybody.post("/api/leak/use", json={"token": page["token"]})).json()
    assert used["network"] == "127.0.0.x" and len(used["steps"]) >= 2
    case = await demo.case(used["caseNumber"])
    assert case["kind"] == "decoy"
    await anybody.aclose()


async def test_truth_is_known_for_every_finding(demo: Demo) -> None:
    async with demo.services.db.session() as session:
        unknown = await session.scalar(
            select(func.count()).select_from(Secret).where(Secret.truth.is_(None))
        )
        ws = await session.get_one(Workspace, demo.id)
    assert unknown == 0 and ws.is_simulated
