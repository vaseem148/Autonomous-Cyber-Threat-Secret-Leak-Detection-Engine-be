"""Hour by hour: store who used which key, and update the evidence against everybody new."""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from app.core.bulk import insert_rows
from app.engine.evidence import Seen, forget, grown_quiet, new_state, read_hour
from app.modules.incidents.desk import Desk
from app.modules.threats.models import Actor, Credential

NEW_USERS_PRIOR = (2, 2000)  # before anything is known: one new user per thousand key-hours


@dataclass(frozen=True)
class Use:
    """One user of one key in one hour, from whatever log it came."""

    credential: Credential
    actor: str
    name: str
    kind: str
    network: str
    network_kind: str
    country: str
    agent: str
    calls: int
    probes: int
    denied: int
    mb: float
    ours: bool = False
    dead: bool = False  # tried with a key that no longer works
    stale: bool = False  # with the old key, shortly before it died
    outage: bool = False  # our own service, refused because its key was switched off
    start: float = 0.0  # share of the hour before the first call, if the log is that exact
    truth: bool | None = None


class Watch:
    """Collects rows, so that a whole day of history is written with a few statements."""

    def __init__(self, desk: Desk) -> None:
        self.desk = desk
        self.usage: dict[tuple[uuid.UUID, datetime, uuid.UUID], list[float]] = {}
        self.evidence: dict[tuple[uuid.UUID, datetime], list[float]] = {}

    def _new_users_per_hour(self) -> float:
        new = sum(1 for a in self.desk.actors.values() if a.kind != "service")
        hours = sum(int(c.watch.get("hours", 0)) for c in self.desk.credentials.values())
        return (new + NEW_USERS_PRIOR[0]) / (hours + NEW_USERS_PRIOR[1])

    def _actor(self, use: Use, hour: datetime, at: datetime) -> Actor:
        actor = self.desk.actors.get((use.credential.id, use.actor))
        if actor is None:
            actor = Actor(
                id=uuid.uuid4(),
                workspace_id=self.desk.ws.id,
                credential_id=use.credential.id,
                key=use.actor,
                name=use.name,
                kind=use.kind,
                network=use.network,
                network_kind=use.network_kind,
                country=use.country,
                agent=use.agent,
                first_seen_at=min(hour + timedelta(hours=use.start), at),
                last_seen_at=at,
                standing="ours" if use.ours else "watched",
                truth=use.truth,
            )
            self.desk.session.add(actor)
            self.desk.actors[(use.credential.id, use.actor)] = actor
        actor.last_seen_at = max(actor.last_seen_at, at)
        return actor

    async def hour(
        self,
        hour: datetime,
        uses: Sequence[Use],
        credentials: Sequence[Credential],
        *,
        part: float = 1.0,
        alarms: bool = True,
    ) -> list[Credential]:
        """Read one hour, or the part of it that has passed. Returns the keys that raised an alarm.

        Only a finished hour changes what the engine has learned, so a running hour can be read
        again every few seconds."""
        done = part >= 1
        now = hour + timedelta(hours=min(part, 1.0))
        by_key: dict[uuid.UUID, list[tuple[Use, Actor]]] = defaultdict(list)
        for use in uses:
            actor = self._actor(use, hour, now)
            row = self.usage.setdefault((use.credential.id, hour, actor.id), [0, 0, 0, 0.0])
            for i, value in enumerate((use.calls, use.probes, use.denied, use.mb)):
                row[i] += value
            if use.dead:
                if done:
                    await self.desk.session.flush()
                    await self.desk.knocked(use.credential, actor, use.calls, now)
                continue
            if use.stale:
                continue
            by_key[use.credential.id].append((use, actor))

        rate, line = self._new_users_per_hour(), self.desk.line()
        raised: list[tuple[Credential, Actor, Any]] = []
        for credential in credentials:
            pairs = by_key.get(credential.id, [])
            state = credential.watch or new_state()
            seen = [
                Seen(
                    actor=use.actor,
                    ours=actor.standing == "ours",
                    network_kind=use.network_kind,
                    country=use.country,
                    calls=use.calls,
                    probes=use.probes,
                    denied=0 if use.outage else use.denied,
                    mb=use.mb,
                )
                for use, actor in pairs
            ]
            reading = read_hour(state, seen, new_users_per_hour=rate, part=part)
            trusted = list(reading.trusted)
            credential.log_odds = round(reading.log_odds, 4)
            e = reading.evidence if reading.log_odds > 0 else type(reading.evidence)()
            self.evidence[(credential.id, hour)] = [
                credential.log_odds, e.network, e.probing, e.refused, e.volume,
            ]  # fmt: skip
            following = reading.state
            if done:
                quiet = grown_quiet(following, line)
                trusted += quiet
                following = forget(following, quiet)
                credential.watch = following
                for name in trusted:
                    self.desk.actors[(credential.id, name)].standing = "ours"
            if alarms and reading.actor is not None and reading.log_odds >= line:
                actor = self.desk.actors[(credential.id, reading.actor)]
                if actor.standing == "watched":
                    raised.append((credential, actor, reading))
        for credential, actor, reading in raised:
            kept = credential.watch
            credential.watch = reading.state  # the sentence needs the counts of this hour too
            await self.desk.session.flush()
            await self.desk.alarm(credential, actor, reading.evidence, now)
            if not done:
                credential.watch = kept
        return [credential for credential, _, _ in raised]

    async def flush(self) -> None:
        session = self.desk.session
        await session.flush()
        keys, rows = list(self.usage), list(self.usage.values())
        await insert_rows(
            session,
            "usage_hourly",
            {
                "credential_id": ("uuid", [k[0] for k in keys]),
                "hour": ("timestamptz", [k[1] for k in keys]),
                "actor_id": ("uuid", [k[2] for k in keys]),
                "calls": ("int", [int(r[0]) for r in rows]),
                "probes": ("int", [int(r[1]) for r in rows]),
                "denied": ("int", [int(r[2]) for r in rows]),
                "mb": ("float8", [float(r[3]) for r in rows]),
            },
            """ON CONFLICT (credential_id, hour, actor_id) DO UPDATE
               SET calls = excluded.calls, probes = excluded.probes, denied = excluded.denied,
                   mb = excluded.mb""",
        )
        # A running hour is read again and again. Its highest point stays, also after the key died.
        marks, values = list(self.evidence), list(self.evidence.values())
        await insert_rows(
            session,
            "watch_hourly",
            {
                "credential_id": ("uuid", [m[0] for m in marks]),
                "hour": ("timestamptz", [m[1] for m in marks]),
                "log_odds": ("float8", [v[0] for v in values]),
                "network": ("float8", [v[1] for v in values]),
                "probing": ("float8", [v[2] for v in values]),
                "refused": ("float8", [v[3] for v in values]),
                "volume": ("float8", [v[4] for v in values]),
            },
            """ON CONFLICT (credential_id, hour) DO UPDATE
               SET log_odds = excluded.log_odds, network = excluded.network,
                   probing = excluded.probing, refused = excluded.refused,
                   volume = excluded.volume
               WHERE excluded.log_odds >= watch_hourly.log_odds""",
        )
        self.usage.clear()
        self.evidence.clear()
