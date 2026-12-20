"""Small builders. They use the app's own services, so a test cannot build an impossible state."""

import itertools
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx

from app.core.config import Settings
from app.core.db import Database
from app.core.security import create_access_token, hash_password
from app.core.timeutil import utcnow
from app.modules.auth.models import User
from app.modules.workspaces.models import Membership, Role, Workspace
from app.modules.workspaces.service import create_workspace

PASSWORD = "Passw0rd!"
_numbers = itertools.count(1)


@dataclass
class Member:
    user: User
    role: Role
    headers: dict[str, str]


@dataclass
class Team:
    workspace: Workspace
    members: list[Member] = field(default_factory=list)

    @property
    def id(self) -> uuid.UUID:
        return self.workspace.id

    @property
    def url(self) -> str:
        return f"/api/workspaces/{self.workspace.id}"

    @property
    def headers(self) -> dict[str, str]:
        return self.members[0].headers


async def make_user(db: Database, settings: Settings) -> User:
    n = next(_numbers)
    async with db.session() as session, session.begin():
        user = User(
            email=f"user{n}@example.com",
            name=f"User {n}",
            password_hash=hash_password(PASSWORD, settings),
        )
        session.add(user)
    return user


def headers_for(user: User, settings: Settings) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id, 'user', settings)}"}


async def make_team(db: Database, settings: Settings, *roles: Role) -> Team:
    """A real (not simulated) workspace with one member per role, by default one owner."""
    users = [await make_user(db, settings) for _ in roles or (Role.OWNER,)]
    async with db.session() as session, session.begin():
        workspace = await create_workspace(session, settings, name="Test company")
        for user, role in zip(users, roles or (Role.OWNER,), strict=True):
            session.add(Membership(workspace_id=workspace.id, user_id=user.id, role=role))
    return Team(
        workspace,
        [
            Member(user, role, headers_for(user, settings))
            for user, role in zip(users, roles or (Role.OWNER,), strict=True)
        ],
    )


@dataclass
class Program:
    """A program of the company with an API key: the command line tool, or a log exporter."""

    client: httpx.AsyncClient
    key: str

    async def post(self, path: str, body: dict[str, Any]) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self.key}"}
        return await self.client.post(path, json=body, headers=headers)

    async def findings(self, *items: dict[str, Any], **more: Any) -> httpx.Response:
        return await self.post(
            "/api/findings", {"repository": "shop-api", "findings": list(items), **more}
        )

    async def usage(self, *rows: dict[str, Any]) -> httpx.Response:
        return await self.post("/api/usage", {"rows": list(rows)})


async def make_program(client: httpx.AsyncClient, team: Team) -> Program:
    created = await client.post(f"{team.url}/keys", json={"name": "ci"}, headers=team.headers)
    assert created.status_code == 201, created.text
    return Program(client, created.json()["key"])


def finding(number: int = 1, **more: Any) -> dict[str, Any]:
    """One finding as the command line tool uploads it: a mask and a fingerprint, no secret."""
    return {
        "rule": "stripe_live_key",
        "mask": "sk_live_••••••42af",
        "fingerprint": f"{number:032x}",
        "path": "config/payments.env",
        "line": 12,
        "commit": f"{number:08x}c0ffee",
        "author": "layla",
        "probability": 0.97,
        "reasons": [{"key": "known_format", "weight": 1.6}],
        "facts": {"stripe_mode": "live"},
        **more,
    }


def usage(hour: datetime, number: int = 1, **more: Any) -> dict[str, Any]:
    """One hour of one user of a key."""
    return {
        "fingerprint": f"{number:032x}",
        "name": "Card payments",
        "rule": "stripe_live_key",
        "hour": hour.isoformat(),
        "actor": "checkout",
        "network": "Company cloud",
        "networkKind": "cloud",
        "country": "AE",
        "agent": "checkout/2.4",
        "calls": 400,
        "probes": 3,
        "denied": 1,
        "mb": 2.5,
        **more,
    }


def stranger(hour: datetime, number: int = 1, **more: Any) -> dict[str, Any]:
    """Somebody on a rented server far away who tries every door."""
    return usage(
        hour,
        number,
        actor="203.0.113.x",
        network="Rented server",
        networkKind="hosting",
        country="SC",
        agent="python-requests/2.31",
        calls=240,
        probes=130,
        denied=70,
        mb=1.0,
        **more,
    )


def full_hours(count: int) -> list[datetime]:
    """The last complete hours, oldest first."""
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    return [now - timedelta(hours=n) for n in range(count, 0, -1)]
