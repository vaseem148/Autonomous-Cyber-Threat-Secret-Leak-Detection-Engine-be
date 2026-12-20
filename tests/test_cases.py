"""A real company: programs send findings and usage, Kashif opens cases, people decide."""

from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select, text, update

from app.core.config import Settings
from app.core.db import Database
from app.core.timeutil import utcnow
from app.engine.evidence import LEARN_HOURS
from app.modules.audit.models import AuditEntry
from app.modules.workspaces.models import Role

from .factories import Team, finding, full_hours, make_program, make_team, stranger, usage

WEEK = LEARN_HOURS + 2


async def get(client: httpx.AsyncClient, team: Team, path: str) -> Any:
    answer = await client.get(path, headers=team.headers)
    assert answer.status_code == 200, (path, answer.text)
    return answer.json()


async def post(client: httpx.AsyncClient, team: Team, path: str, body: Any = None) -> Any:
    answer = await client.post(path, json=body or {}, headers=team.headers)
    assert answer.status_code < 300, (path, answer.text)
    return answer.json()


def kinds(case: dict[str, Any]) -> list[str]:
    return [event["kind"] for event in case["events"]]


async def test_a_finding_becomes_one_case_that_explains_itself(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    assert (await program.findings(finding())).json() == {"stored": 1, "new": 1, "cases": [1]}
    assert (await program.findings(finding())).json() == {"stored": 1, "new": 0, "cases": []}
    # The same secret in another file is another place, not another case.
    again = await program.findings(finding(path="src/pay.ts", line=3))
    assert again.json()["cases"] == []

    row = (await get(client, team, f"{team.url}/cases"))["items"][0]
    case = await get(client, team, f"/api/cases/{row['id']}")
    assert (case["number"], case["status"], case["waitingFor"]) == (1, "waiting", "revoke")
    assert kinds(case)[:3] == ["found", "facts", "used_by"] and "asked" in kinds(case)
    assert "97" in case["events"][1]["text"]["en"]
    secret = (await get(client, team, f"{team.url}/secrets"))["items"][0]
    assert secret["places"] == 2 and secret["case"]["number"] == 1
    detail = await get(client, team, f"/api/secrets/{secret['id']}")
    assert [o["path"] for o in detail["occurrences"]] == ["config/payments.env", "src/pay.ts"]
    assert detail["reasons"][0]["weight"] == 1.6


async def test_a_public_repository_is_worse_and_a_weak_finding_waits_for_a_person(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    await program.findings(finding(1), finding(2, probability=0.3), finding(3, probability=0.02))
    await program.findings(finding(4), repository="sdk", isPublic=True)
    cases = (await get(client, team, f"{team.url}/cases"))["items"]
    assert [(c["number"], c["severity"], c["isPublic"]) for c in cases] == [
        (2, "high", True),
        (1, "medium", False),
    ]
    page = await get(client, team, f"{team.url}/secrets?view=all")
    assert {k: page["counts"][k] for k in ("open", "review", "ignored", "all")} == {
        "open": 2,
        "review": 1,
        "ignored": 1,
        "all": 4,
    }
    (weak,) = (await get(client, team, f"{team.url}/secrets?view=review"))["items"]
    await post(client, team, f"/api/secrets/{weak['id']}/verdict", {"verdict": "real"})
    assert (await get(client, team, f"{team.url}/cases"))["items"][0]["number"] == 3
    await post(client, team, f"/api/secrets/{weak['id']}/verdict", {"verdict": "false_alarm"})
    closed = (await get(client, team, f"{team.url}/cases?status=closed"))["items"]
    assert [c["number"] for c in closed] == [3]


async def test_uploads_never_carry_a_secret(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    raw = await program.findings(finding(mask="the-whole-secret-in-clear-text"))
    assert raw.status_code == 422 and raw.json()["error"]["code"] == "NOT_MASKED"
    unknown = await program.findings(finding(rule="myspace_password"))
    assert unknown.status_code == 422 and unknown.json()["error"]["code"] == "UNKNOWN_RULE"
    assert (await get(client, team, f"{team.url}/secrets?view=all"))["items"] == []


async def test_a_stranger_raises_one_alarm_and_a_person_may_know_better(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    hours = full_hours(WEEK + 3)
    quiet = [usage(hour) for hour in hours[:WEEK]]
    assert (await program.usage(*quiet)).json() == {"stored": WEEK, "alarms": []}
    answer = (await program.usage(usage(hours[WEEK]), stranger(hours[WEEK]))).json()
    assert len(answer["alarms"]) == 1
    # The same rows again, for example after a time-out: nothing counts twice.
    repeated = (await program.usage(usage(hours[WEEK]), stranger(hours[WEEK]))).json()
    assert repeated == {"stored": 0, "alarms": []}
    later = (await program.usage(usage(hours[WEEK + 1]), stranger(hours[WEEK + 1]))).json()
    assert later == {"stored": 2, "alarms": []}  # one alarm is enough

    (row,) = (await get(client, team, f"{team.url}/cases"))["items"]
    assert (row["kind"], row["severity"]) == ("stranger", "critical")
    case = await get(client, team, f"/api/cases/{row['id']}")
    assert kinds(case)[0] == "alarm" and "240 calls" in case["events"][0]["text"]["en"]
    (key,) = await get(client, team, f"{team.url}/credentials")
    detail = await get(client, team, f"/api/credentials/{key['id']}")
    people = {a["network"]: a for a in detail["actors"]}
    assert people["Rented server"]["standing"] == "stranger"
    assert people["Company cloud"]["standing"] == "ours"

    trust = f"/api/actors/{people['Rented server']['id']}/standing"
    await post(client, team, trust, {"ours": True})
    closed = await get(client, team, f"/api/cases/{row['id']}")
    assert closed["status"] == "closed" and "ours" in closed["events"][-2]["text"]["en"].lower()
    calm = (await program.usage(stranger(hours[WEEK + 2]))).json()
    assert calm == {"stored": 1, "alarms": []}


async def test_usage_must_be_plausible(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    program = await make_program(client, team)
    now = utcnow()
    for wrong in (now + timedelta(hours=2), now - timedelta(days=200)):
        refused = await program.usage(usage(wrong))
        assert refused.status_code == 422 and refused.json()["error"]["code"] == "BAD_HOUR"
    for bad in ({"calls": -1}, {"fingerprint": "xyz"}, {"networkKind": "moon"}, {"country": "uae"}):
        assert (await program.usage(usage(now - timedelta(hours=2), **bad))).status_code == 422


async def test_people_decide_and_every_step_is_on_record(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings, Role.OWNER)
    by, program = team.members[0].user.name, await make_program(client, team)
    await program.usage(*(usage(hour) for hour in full_hours(WEEK)))
    await program.findings(finding())
    (row,) = (await get(client, team, f"{team.url}/cases"))["items"]
    url = f"/api/cases/{row['id']}"
    case = await get(client, team, url)
    assert [o["kind"] for o in case["plan"]["options"]] == ["revoke", "rotate", "wait"]
    # Nobody stands still when the key is replaced first, so the policy lets Kashif start it.
    assert (case["status"], case["decidedBy"]) == ("working", "kashif")
    assert (case["actions"][-1]["kind"], case["actions"][-1]["status"]) == ("rotate", "running")

    await post(client, team, f"{url}/note", {"text": "The payments team wants it dead now"})
    await post(client, team, f"{url}/decide", {"kind": "revoke"})
    changed = (await get(client, team, url))["actions"]
    assert [(a["kind"], a["status"]) for a in changed] == [
        ("rotate", "replaced"),
        ("revoke", "running"),
    ]
    twice = await client.post(f"{url}/decide", json={"kind": "revoke"}, headers=team.headers)
    assert twice.status_code == 409 and twice.json()["error"]["code"] == "ALREADY_RUNNING"
    nothing = await client.post(f"{url}/refuse", headers=team.headers)
    assert nothing.status_code == 409 and nothing.json()["error"]["code"] == "NOTHING_TO_REFUSE"
    await post(client, team, f"{url}/close", {"reason": "handled"})
    done = await get(client, team, url)
    assert done["status"] == "closed" and done["actions"][-1]["status"] == "done"
    assert {"note", "decided", "closed"} <= set(kinds(done))
    late = await client.post(f"{url}/note", json={"text": "late"}, headers=team.headers)
    assert late.status_code == 409 and late.json()["error"]["code"] == "CASE_CLOSED"

    log = await get(client, team, f"{team.url}/audit")
    assert [(e["by"], e["action"]["en"]) for e in log["items"][:2]] == [
        (by, "Case closed"),
        (by, "Decision on a case"),
    ]


async def test_the_audit_log_shows_when_somebody_changed_it(
    db: Database, settings: Settings, client: httpx.AsyncClient
) -> None:
    team = await make_team(db, settings)
    for n in range(4):
        await post(client, team, f"{team.url}/keys", {"name": f"key {n}"})
    check = await get(client, team, f"{team.url}/audit/check")
    assert (check["ok"], check["entries"]) == (True, 4)

    async with db.session() as session, session.begin():
        row = (await session.scalars(select(AuditEntry).where(AuditEntry.seq == 2))).one()
        original = row.by
        row.by = "Somebody else"
    broken = await get(client, team, f"{team.url}/audit/check")
    assert (broken["ok"], broken["brokenAt"]) == (False, 2)
    async with db.session() as session, session.begin():
        await session.execute(update(AuditEntry).where(AuditEntry.seq == 2).values(by=original))
    assert (await get(client, team, f"{team.url}/audit/check"))["ok"] is True
    async with db.session() as session, session.begin():
        await session.execute(text("DELETE FROM audit_log WHERE seq = 3"))
    missing = await get(client, team, f"{team.url}/audit/check")
    assert (missing["ok"], missing["brokenAt"]) == (False, 4)
