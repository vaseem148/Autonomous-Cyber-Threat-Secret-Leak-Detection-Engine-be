"""Accounts and workspace administration: sessions, roles, members, settings, health, errors."""

from datetime import UTC, datetime, timedelta

import httpx
from fastapi import FastAPI
from sqlalchemy import update

from app.core.config import Settings
from app.core.db import Database
from app.modules.auth.models import RefreshToken
from app.modules.workspaces.models import Role

from .conftest import WEB_ORIGIN
from .factories import make_team, make_user

NEW = {
    "email": "layla@example.com",
    "password": "Passw0rd!",
    "name": "Layla Haddad",
    "workspaceName": "Layla's company",
}


async def test_register_login_refresh_rotation_and_logout(
    db: Database, client: httpx.AsyncClient
) -> None:
    registered = await client.post("/api/auth/register", json=NEW)
    assert registered.status_code == 201, registered.text
    assert "ks_refresh" in registered.cookies and "refresh" not in registered.text.lower()
    me = await client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {registered.json()['accessToken']}"}
    )
    assert [w["role"] for w in me.json()["workspaces"]] == ["owner"]
    assert (await client.post("/api/auth/register", json=NEW)).status_code == 409

    for password, email in (
        ("wrong-password1", NEW["email"]),
        (NEW["password"], "nobody@example.com"),
    ):
        bad = await client.post("/api/auth/login", json={"email": email, "password": password})
        assert (
            bad.status_code == 401 and bad.json()["error"]["code"] == "INVALID_CREDENTIALS"
        )  # same answer for both

    old = client.cookies["ks_refresh"]
    refreshed = await client.post("/api/auth/refresh")
    assert refreshed.status_code == 200 and client.cookies["ks_refresh"] != old
    assert (await client.post("/api/auth/logout")).status_code == 200
    assert "ks_refresh" not in client.cookies
    signed_out = await client.post("/api/auth/refresh")
    assert signed_out.status_code == 204 and signed_out.content == b""
    client.cookies.set("ks_refresh", old, path="/api/auth")  # revoked by the logout
    assert (await client.post("/api/auth/refresh")).status_code == 401


async def test_a_lost_refresh_answer_keeps_the_session_and_a_stolen_token_ends_it(
    db: Database, client: httpx.AsyncClient
) -> None:
    """A page that is reloaded while it loads never stores the new cookie and sends the old one."""

    async def refresh(token: str) -> httpx.Response:
        client.cookies.clear()
        client.cookies.set("ks_refresh", token, path="/api/auth")
        return await client.post("/api/auth/refresh")

    old = (await client.post("/api/auth/register", json=NEW)).cookies["ks_refresh"]
    lost, kept = await refresh(old), await refresh(old)
    assert lost.status_code == kept.status_code == 200
    assert len({old, lost.cookies["ks_refresh"], kept.cookies["ks_refresh"]}) == 3
    newest = await refresh(kept.cookies["ks_refresh"])
    assert newest.status_code == 200

    async with db.session() as session, session.begin():
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.rotated_at.is_not(None))
            .values(rotated_at=datetime.now(UTC) - timedelta(minutes=5))
        )
    replayed = await refresh(old)
    assert replayed.status_code == 401
    assert replayed.json()["error"]["code"] == "REFRESH_REUSED"
    assert (await refresh(newest.cookies["ks_refresh"])).status_code == 401


async def test_a_new_workspace_answers_on_every_page(
    db: Database, client: httpx.AsyncClient
) -> None:
    """The way a stranger starts: registration only, without demo data or a test factory."""
    session = (await client.post("/api/auth/register", json=NEW)).json()
    client.headers["Authorization"] = f"Bearer {session['accessToken']}"
    me = (await client.get("/api/auth/me")).json()
    url = f"/api/workspaces/{me['workspaces'][0]['workspaceId']}"
    for page in ("live", "cases", "secrets", "credentials", "decoys", "audit", "policy", "keys"):
        empty = await client.get(f"{url}/{page}")
        assert empty.status_code == 200, (page, empty.text)
    assert (await client.get(f"{url}/audit/check")).json()["ok"] is True
    # Only the simulated company knows the truth, and only it has a clock to move.
    for page in ("accuracy", "demo"):
        refused = await client.get(f"{url}/{page}")
        assert refused.status_code == 409 and refused.json()["error"]["code"] == "NOT_A_DEMO"


async def test_members_are_managed_by_owners_and_one_owner_must_stay(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings, Role.OWNER, Role.ANALYST)
    owner, analyst = team.members
    url = f"{team.url}/members"
    newcomer = await make_user(db, settings)
    payload = {"email": newcomer.email, "role": "viewer"}
    assert (await client.post(url, headers=analyst.headers, json=payload)).status_code == 403
    assert (await client.post(url, headers=owner.headers, json=payload)).status_code == 201
    assert len((await client.get(url, headers=analyst.headers)).json()) == 3
    last = await client.patch(
        f"{url}/{owner.user.id}", headers=owner.headers, json={"role": "viewer"}
    )
    assert last.status_code == 409 and last.json()["error"]["code"] == "LAST_OWNER"
    promoted = await client.patch(
        f"{url}/{analyst.user.id}", headers=owner.headers, json={"role": "owner"}
    )
    assert promoted.status_code == 200
    assert (await client.delete(f"{url}/{owner.user.id}", headers=owner.headers)).status_code == 200
    log = (await client.get(f"{team.url}/audit", headers=analyst.headers)).json()
    assert [e["action"]["en"] for e in log["items"]] == [
        "Member removed",
        "Role changed",
        "Member added",
    ]


async def test_settings_and_policy_are_changed_by_owners(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings, Role.OWNER, Role.ANALYST)
    owner, analyst = team.members
    change = {"name": "Oud House"}
    assert (await client.patch(team.url, headers=analyst.headers, json=change)).status_code == 403
    changed = await client.patch(team.url, headers=owner.headers, json=change)
    assert changed.status_code == 200 and changed.json()["name"] == "Oud House", changed.text
    assert (
        await client.patch(team.url, headers=owner.headers, json={"name": "x"})
    ).status_code == 422

    url = f"{team.url}/policy"
    policy = (await client.get(url, headers=analyst.headers)).json()
    assert policy["rotateAlone"] and policy["falseAlarmsPerMonth"] == 1.0
    stricter = {**policy, "revokeAlone": False, "maxDowntimeCost": 500}
    assert (await client.put(url, headers=analyst.headers, json=stricter)).status_code == 403
    assert (await client.put(url, headers=owner.headers, json=stricter)).json() == stricter
    for bad in ({"falseAlarmsPerMonth": 0}, {"leakThreshold": 2}, {"maxDowntimeCost": -1}):
        refused = await client.put(url, headers=owner.headers, json={**policy, **bad})
        assert refused.status_code == 422, bad


async def test_health_metrics_and_request_ids(app: FastAPI, client: httpx.AsyncClient) -> None:
    health = await client.get("/api/health", headers={"X-Request-ID": "abc-123"})
    body = health.json()
    assert health.status_code == 200 and health.headers["x-request-id"] == "abc-123"
    assert (body["database"], body["realtime"], body["migration"]) == ("ok", "listening", "0001")
    assert body["seed"]["state"] in ("idle", "done")
    assert "kashif_" in (await client.get("/metrics")).text
    spec = (await client.get("/api/openapi.json")).json()
    assert len(spec["paths"]) > 40 and (await client.get("/api/docs")).status_code == 200


async def test_errors_share_one_shape_and_cors_is_limited(client: httpx.AsyncClient) -> None:
    missing = await client.get("/api/nope")
    assert missing.status_code == 404 and set(missing.json()["error"]) == {
        "code",
        "message",
        "details",
    }
    invalid = await client.post("/api/auth/login", json={"email": "x"})
    assert invalid.status_code == 422 and invalid.json()["error"]["code"] == "VALIDATION_ERROR"
    preflight = {"Access-Control-Request-Method": "GET"}
    ours = await client.options("/api/auth/me", headers={**preflight, "Origin": WEB_ORIGIN})
    evil = await client.options(
        "/api/auth/me", headers={**preflight, "Origin": "https://evil.example"}
    )
    assert (
        ours.headers["access-control-allow-origin"] == WEB_ORIGIN
        and "access-control-allow-origin" not in evil.headers
    )
