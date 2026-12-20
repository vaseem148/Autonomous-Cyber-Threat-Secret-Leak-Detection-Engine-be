"""Who may see what, secrets at rest, and the settings that production refuses."""

import re
import uuid
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI

from app.core.config import Settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.db import Database
from app.core.errors import AppError
from app.modules.workspaces.models import Role

from .factories import finding, make_program, make_team

POLICY = {
    "rotateAlone": True,
    "revokeAlone": True,
    "maxDowntimeCost": 3000,
    "falseAlarmsPerMonth": 1,
    "leakThreshold": 0.5,
}
BODIES: dict[str, Any] = {
    "": {"name": "Another name"},
    "/members": {"email": "someone@example.com", "role": "viewer"},
    "/policy": POLICY,
    "/decoys": {"name": "Old password", "kind": "api", "place": "Wiki"},
    "/keys": {"name": "ci"},
    "/webhook": {"url": "https://hooks.example/kashif"},
    "/webhook/test": {},
    "/demo/advance": {"days": 1},
    "/demo/running": {"running": True},
    "/demo/attack": {"scenario": "quiet_thief"},
    "/decide": {"kind": "revoke"},
    "/note": {"text": "I looked at it"},
    "/close": {"reason": "handled"},
    "/verdict": {"verdict": "real"},
    "/standing": {"ours": True},
}


def _endpoints(app: FastAPI) -> list[tuple[str, str]]:
    return [
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
        if "{" in path
    ]


async def test_nothing_of_a_company_is_open_to_strangers(
    app: FastAPI, db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    """Every endpoint that names something: 401 without a session, 404 with somebody else's."""
    mine, other = await make_team(db, settings), await make_team(db, settings)
    checked = 0
    for method, path in _endpoints(app):
        url = path.replace("{workspace_id}", str(mine.id))
        url = url.replace("{user_id}", str(mine.members[0].user.id))
        url = re.sub(r"\{\w+\}", str(uuid.uuid4()), url)
        ending = re.sub(r"^.*?\{\w+\}", "", path)
        body = None if method in ("GET", "DELETE") else BODIES.get(ending, {"role": "viewer"})
        anonymous = await client.request(method, url, json=body)
        assert anonymous.status_code == 401, (method, path, anonymous.text)
        stranger = await client.request(method, url, json=body, headers=other.headers)
        assert stranger.status_code == 404, (method, path, stranger.text)
        checked += 1
    assert checked > 35


async def test_viewers_read_and_do_not_change(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings, Role.OWNER, Role.ANALYST, Role.VIEWER)
    owner, analyst, viewer = team.members
    program = await make_program(client, team)
    await program.findings(finding())
    case = (await client.get(f"{team.url}/cases", headers=viewer.headers)).json()["items"][0]
    secret = (await client.get(f"{team.url}/secrets", headers=viewer.headers)).json()["items"][0]

    for member in (viewer, analyst):  # only owners touch these
        for method, ending in (
            ("POST", "/members"),
            ("PUT", "/policy"),
            ("POST", "/keys"),
            ("PUT", "/webhook"),
            ("POST", "/webhook/test"),
        ):
            refused = await client.request(
                method, team.url + ending, json=BODIES[ending], headers=member.headers
            )
            assert refused.status_code == 403, (ending, refused.text)
            assert refused.json()["error"]["code"] == "FORBIDDEN"
    for url in (
        f"{team.url}/decoys",
        f"/api/cases/{case['id']}/decide",
        f"/api/cases/{case['id']}/note",
        f"/api/cases/{case['id']}/close",
        f"/api/cases/{case['id']}/summary",
        f"/api/secrets/{secret['id']}/verdict",
    ):
        body = BODIES.get("/" + url.rsplit("/", 1)[-1], {})
        refused = await client.post(url, json=body, headers=viewer.headers)
        assert refused.status_code == 403, (url, refused.text)
    assert (await client.get(f"{team.url}/keys", headers=owner.headers)).status_code == 200


async def test_api_keys_open_only_what_programs_need_and_die_when_revoked(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    as_program = {"Authorization": f"Bearer {program.key}"}
    assert (await client.get("/api/cli/config", headers=as_program)).status_code == 200
    assert (await client.get(f"{team.url}/secrets", headers=as_program)).status_code == 401

    listed = (await client.get(f"{team.url}/keys", headers=team.headers)).json()
    assert program.key not in str(listed) and listed[0]["last4"] == program.key[-4:]
    revoke = f"/api/keys/{listed[0]['id']}"
    assert (await client.delete(revoke, headers=team.headers)).status_code == 200
    dead = await program.findings(finding())
    assert dead.status_code == 401 and dead.json()["error"]["code"] == "KEY_INVALID"
    for wrong in ({}, {"Authorization": "Bearer nonsense"}, team.headers):
        refused = await client.get("/api/cli/config", headers=wrong)
        assert refused.status_code == 401 and refused.json()["error"]["code"] == "KEY_MISSING"


def test_the_two_secrets_of_a_company_are_encrypted_at_rest() -> None:
    key = Fernet.generate_key().decode()
    value = "a" * 64
    encrypted = encrypt_secret(value, key)
    assert value not in encrypted and decrypt_secret(encrypted, key) == value
    with pytest.raises(AppError):
        decrypt_secret(encrypted, Fernet.generate_key().decode())


@pytest.mark.parametrize("missing", ["jwt_secret", "secrets_key"])
def test_production_refuses_the_development_keys(missing: str) -> None:
    good: dict[str, Any] = {
        "env": "production",
        "database_url": "postgresql://user@db.example/kashif",
        "jwt_secret": "a-long-random-production-secret-0123456789",
        "secrets_key": Fernet.generate_key().decode(),
        "cookie_secure": True,
        "web_origin": "https://kashif.example",
    }
    assert Settings(**good).env == "production"
    del good[missing]
    with pytest.raises(ValueError, match=missing.upper()):
        Settings(**good)
