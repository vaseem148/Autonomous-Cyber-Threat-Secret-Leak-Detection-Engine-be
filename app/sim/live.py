"""Moves the demo company forward: two minutes per second while somebody watches, or by days.

A step first lets the company work (commits, use of keys, thieves) and then lets Kashif work, in the
same transaction that moves the clock. Whatever happens to the process, no minute is lost or
counted twice. The 20 weeks of history are made by exactly the same steps, only longer ones.
"""

import math
import random
import uuid
from datetime import datetime, timedelta

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.bulk import insert_rows
from app.core.config import Settings
from app.core.db import Database
from app.core.realtime import RealtimeHub, publish
from app.core.timeutil import utcnow
from app.modules.incidents.desk import Desk
from app.modules.leaks.store import from_scan, repo_named, store
from app.modules.threats.watch import Use, Watch
from app.modules.workspaces.models import Workspace
from app.scanner import corpus
from app.scanner import kashif as scanner
from app.sim import company as co
from app.sim import world as w
from app.sim.company import KEY_BY_NAME
from app.sim.models import SimState

log = structlog.get_logger("sim")
EPS = 1e-9
SHOWN_COMMITS = 8
MAX_FILE_LINES = 12


class Step:
    """One transaction's worth of time at the demo company."""

    def __init__(self, desk: Desk, *, live: bool) -> None:
        assert desk.world is not None
        assert desk.state is not None
        self.desk, self.world, self.state = desk, desk.world, desk.state
        self.watch, self.live = Watch(desk), live
        self.commits: list[tuple[w.SimCommit, int, int]] = []
        self.installed = desk.hours(desk.ws.installed_at) if desk.ws.installed_at else 0.0
        desk.live = live

    def at(self, hour: float) -> datetime:
        return self.state.start_at + timedelta(hours=hour)

    async def run(self, start: float, end: float) -> None:
        installed = self.installed
        days: dict[int, list[w.SimCommit]] = {}
        for hour in range(math.floor(start + EPS), math.ceil(end - EPS)):
            a, b = max(start, float(hour)), min(end, hour + 1.0)
            day = hour // 24
            if day not in days:
                days[day] = self.world.commits(day)
            for commit in days[day]:
                if a < commit.at <= b:
                    await self.scan(commit)
                    if commit.leaked_key is not None:
                        self.world.theft_after_leak(commit)
            watching = b > installed + EPS
            if a <= installed < b:
                await self.desk.first_day(self.at(installed))
            if watching:
                await self.desk.carry_on(self.at(b))
            await self._usage(hour, b - hour, alarms=watching)

    async def scan(self, commit: w.SimCommit) -> None:
        """A commit arrives and is scanned. Before the installation it only waits to be read."""
        desk, at = self.desk, self.at(commit.at)
        repo = await repo_named(desk, commit.repo.name)
        seen_at = at + timedelta(seconds=2)
        early = commit.at < self.installed
        if early:
            assert desk.ws.installed_at is not None
            seen_at = desk.ws.installed_at
        leaks = lookalikes = 0
        for snippet in commit.snippets:
            findings = scanner.scan_text(snippet.text, snippet.path)
            real = {p.identity for p in snippet.planted if p.real}
            for finding in findings:
                found = from_scan(
                    finding,
                    findings,
                    snippet.text,
                    desk.secret_key,
                    path=snippet.path,
                    sha=commit.sha,
                    author=commit.author,
                    at=at,
                    still_there=int(commit.sha[:2], 16) >= 90,  # a third was removed from the file
                    truth=finding.identity in real,
                )
                await store(desk, repo, found, seen_at, cases=not early)
                leaks += finding.verdict == "leak"
                lookalikes += finding.verdict == "ignored"
            missed = real - {f.identity for f in findings}
            if missed:
                tally = self.world.story["tally"]
                tally["missed"] = int(tally.get("missed", 0)) + len(missed)
        self.commits.append((commit, leaks, lookalikes))

    async def _usage(self, hour: int, part: float, *, alarms: bool) -> None:
        desk = self.desk
        uses = []
        for full in self.world.uses(hour):
            use = full.upto(min(part, 1.0) if part < 1 - EPS else 1.0)
            if use is None or use.calls <= 0:
                continue
            credential = desk.by_key[use.key]
            uses.append(
                Use(
                    credential=credential,
                    actor=use.who.key,
                    name=use.who.name,
                    kind=use.who.kind,
                    network=use.who.network,
                    network_kind=use.who.network_kind,
                    country=use.who.country,
                    agent=use.who.agent,
                    calls=use.calls,
                    probes=use.probes,
                    denied=use.denied,
                    mb=use.mb,
                    ours=use.ours,
                    dead=use.dead,
                    stale=0 < use.generation < credential.generation,
                    outage=use.outage,
                    start=use.start,
                    truth=use.who.thief,
                )
            )
        await self.watch.hour(
            self.at(hour),
            uses,
            list(desk.credentials.values()),
            part=part if part < 1 - EPS else 1.0,
            alarms=alarms,
        )

    async def save(self) -> None:
        await self.watch.flush()
        rows = self.commits
        await insert_rows(
            self.desk.session,
            "commits",
            {
                "workspace_id": ("uuid", [self.desk.ws.id] * len(rows)),
                "repo_id": ("uuid", [self.desk.repos[c.repo.name].id for c, _, _ in rows]),
                "sha": ("text", [c.sha for c, _, _ in rows]),
                "author": ("text", [c.author for c, _, _ in rows]),
                "message": ("text", [c.message for c, _, _ in rows]),
                "at": ("timestamptz", [self.at(c.at) for c, _, _ in rows]),
                "files": ("int", [len(c.snippets) for c, _, _ in rows]),
                "lines": (
                    "int",
                    [sum(s.text.count("\n") + 1 for s in c.snippets) for c, _, _ in rows],
                ),
                "leaks": ("int", [n for _, n, _ in rows]),
                "lookalikes": ("int", [n for _, _, n in rows]),
            },
        )


async def push_leak(desk: Desk, at: datetime, key: str | None, *, public: bool) -> Step:
    """Somebody pushes a key at this moment. The commit goes through the scanner like every other
    one. `key`: a name from the vault, or None for a secret that the vault does not know."""
    assert desk.state is not None
    hour = desk.hours(at)
    rng = random.Random(f"push:{key}:{hour}")
    spec = KEY_BY_NAME[key] if key is not None else None
    repos = [r for r in co.REPOS if r.is_public is public]
    repo = next((r for r in repos if spec and r.language in spec.languages), repos[0])
    if key is not None and spec is not None:
        rule, value = spec.rule, w.key_value(desk.state.seed, key, desk.by_key[key].generation)
    else:
        rule = "github_pat"
        value = corpus.new_secret(rng, rule)
    step = Step(desk, live=True)
    await step.scan(
        w.SimCommit(
            at=hour,
            repo=repo,
            author=rng.choice(co.PEOPLE[repo.team]),
            message="Quick fix for the demo",
            sha=f"{rng.getrandbits(160):040x}",
            snippets=(corpus.leak(rng, rule, value, language=repo.language),),
        )
    )
    await step.save()
    return step


class LiveCompany:
    def __init__(self, db: Database, settings: Settings, hub: RealtimeHub) -> None:
        self.db, self.settings, self.hub = db, settings, hub

    async def tick(self) -> None:
        """Called every few seconds. Advances the companies that somebody is looking at."""
        for workspace_id in list(self.hub.rooms):
            async with self.db.session() as session:
                state = await session.get(SimState, workspace_id)
                ws = await session.get(Workspace, workspace_id)
                if state is None or ws is None or ws.clock_at is None or not state.running:
                    continue
                if (ws.clock_at - state.start_at).days >= self.settings.sim_max_days:
                    continue
                last = state.ticked_at
            usual = self.settings.sim_tick_seconds
            elapsed = (utcnow() - last).total_seconds() if last else usual
            if elapsed < usual * 0.8:
                continue  # another instance is moving this company
            step = timedelta(seconds=min(elapsed, usual * 4) * self.settings.sim_speed)
            await self.advance_to(workspace_id, step=step, live=True)

    async def advance_to(
        self,
        workspace_id: uuid.UUID,
        target: datetime | None = None,
        *,
        step: timedelta | None = None,
        live: bool = False,
        announce: bool = True,
    ) -> None:
        """Move the clock to `target`, or by `step`. Every day (or part) is its own transaction."""
        while True:
            async with self.db.session() as session, session.begin():
                ws = await session.scalar(select(Workspace).where(Workspace.id == workspace_id))
                if ws is None:
                    return
                desk = await Desk.open(session, ws, self.settings)
                assert ws.clock_at is not None
                assert desk.state is not None
                if target is None:
                    target = ws.clock_at + (step or timedelta(0))
                if ws.clock_at >= target:
                    return
                await self._step(session, ws, desk, target, live=live, announce=announce)

    async def _step(
        self,
        session: AsyncSession,
        ws: Workspace,
        desk: Desk,
        target: datetime,
        *,
        live: bool,
        announce: bool,
    ) -> None:
        assert ws.clock_at is not None
        assert desk.state is not None
        start = desk.hours(ws.clock_at)
        next_midnight = (math.floor(start / 24 + EPS) + 1) * 24.0
        end = min(desk.hours(target), next_midnight)
        step = Step(desk, live=live)
        await step.run(start, end)
        ws.clock_at = step.at(end) if end < desk.hours(target) else target
        desk.state.ticked_at = utcnow()
        await step.save()
        await desk.finish(announce=announce)
        if announce and live:
            await publish(session, ws.id, self._news(step, ws))

    def _news(self, step: Step, ws: Workspace) -> dict[str, object]:
        """What changed in the last two seconds, small enough for one message."""
        assert ws.clock_at is not None
        return {
            "type": "live.tick",
            "clock": ws.clock_at.isoformat(),
            "commits": [
                {
                    "repository": c.repo.name,
                    "isPublic": c.repo.is_public,
                    "sha": c.sha[:7],
                    "author": c.author,
                    "message": c.message,
                    "at": step.at(c.at).isoformat(),
                    "files": len(c.snippets),
                    "leaks": leaks,
                    "lookalikes": lookalikes,
                }
                for c, leaks, lookalikes in step.commits[-SHOWN_COMMITS:]
            ],
            "odds": {
                c.key: round(c.log_odds, 2)
                for c in step.desk.credentials.values()
                if c.log_odds > 0.05
            },
        }
