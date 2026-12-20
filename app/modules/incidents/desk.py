"""The desk where cases are worked on.

A case goes through the same steps every time: what was found, is it real, who uses the key, is one
of them a stranger, what does it open, what does every option cost. Then the policy, and not a
model, says whether Kashif may act or has to ask. All steps stay in the case with their numbers.

One `Desk` serves one transaction. It loads what it needs once, so that 20 weeks of history can go
through exactly the same code as a live minute.
"""

import random
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.core.config import Settings
from app.core.jobs import enqueue
from app.core.realtime import publish
from app.core.schemas import Text
from app.core.timeutil import utcnow
from app.engine.decision import Decision, decide, switch_hours, taken
from app.engine.evidence import HAZARD, Evidence, alarm_line, forget, stranger_probability
from app.modules.audit.service import record
from app.modules.incidents import words
from app.modules.incidents.models import Action, Incident, IncidentEvent
from app.modules.incidents.policy import policy_of
from app.modules.incidents.words import KASHIF
from app.modules.leaks.models import Occurrence, Repo, Secret
from app.modules.threats.models import Actor, Credential
from app.modules.threats.schemas import CurvePoint, OptionOut, PlanOut
from app.modules.threats.surroundings import Surroundings, surroundings
from app.modules.workspaces.models import Workspace
from app.modules.workspaces.service import fingerprint_key, lock_workspace
from app.scanner import kashif as scanner
from app.scanner.texts import REASON_TEXT
from app.sim.models import SimState
from app.sim.world import World, downtime, key_value

COLLEAGUE = "Omar Haddad"  # decides in the demo when no visitor does
TICKET_HOURS = 24 * 5.0  # how long a ticket waits in a company without Kashif (an assumption)
WEBHOOK_JOB = "webhook.deliver"


def reason_texts(reasons: Iterable[dict[str, Any]], limit: int = 6) -> list[Text]:
    out = []
    for reason in list(reasons)[:limit]:
        pair = REASON_TEXT.get(str(reason["key"]))
        if pair is not None:
            en, ar = pair[0] if float(reason["weight"]) > 0 else pair[1]
            out.append(Text(en=en, ar=ar))
    return out


def severity_of(*, public: bool, alarm: bool, worth: float | None) -> str:
    if alarm:
        return "critical"
    if worth is None:
        return "high" if public else "medium"
    if public and worth >= 100_000:
        return "critical"
    if public or worth >= 500_000:
        return "high"
    return "medium" if worth >= 50_000 else "low"


def fingerprint_of(rule: str, value: str, key: bytes) -> str:
    return scanner.fingerprint(scanner.identity_of(rule, value), key)


class Desk:
    def __init__(
        self, session: AsyncSession, ws: Workspace, settings: Settings, state: SimState | None
    ) -> None:
        self.session, self.ws, self.settings = session, ws, settings
        self.state = state
        self.world = World(state.seed, state.story) if state else None
        self.policy = policy_of(ws)
        self.secret_key = fingerprint_key(ws, settings)
        self.live = True  # False while days are skipped or the history is written
        self.credentials: dict[uuid.UUID, Credential] = {}
        self.by_key: dict[str, Credential] = {}
        self.by_fingerprint: dict[str, Credential] = {}
        self.actors: dict[tuple[uuid.UUID, str], Actor] = {}
        self.repos: dict[str, Repo] = {}
        self.cases: dict[uuid.UUID, Incident] = {}  # the ones that are not closed
        self.actions: dict[uuid.UUID, Action] = {}  # incident -> proposed or running action
        self.changed: dict[uuid.UUID, Incident] = {}
        self.outbox: list[dict[str, Any]] = []
        self.held: set[uuid.UUID] = set()  # keys of an attack whose end a visitor decides
        self.next_number = 1

    @classmethod
    async def open(
        cls, session: AsyncSession, ws: Workspace, settings: Settings, *, reading: bool = False
    ) -> "Desk":
        """`reading`: only to look at something, so nobody else has to wait."""
        if not reading:
            await lock_workspace(session, ws)
        state = (
            await session.get(
                SimState, ws.id, with_for_update=not reading, populate_existing=not reading
            )
            if ws.is_simulated
            else None
        )
        desk = cls(session, ws, settings, state)
        credentials = await session.scalars(
            select(Credential).where(Credential.workspace_id == ws.id)
        )
        for credential in credentials:
            desk.add_credential(credential)
        for actor in await session.scalars(select(Actor).where(Actor.workspace_id == ws.id)):
            desk.actors[(actor.credential_id, actor.key)] = actor
        for repo in await session.scalars(select(Repo).where(Repo.workspace_id == ws.id)):
            desk.repos[repo.name] = repo
        for case in await session.scalars(
            select(Incident).where(Incident.workspace_id == ws.id, Incident.status != "closed")
        ):
            desk.cases[case.id] = case
        for action in await session.scalars(
            select(Action).where(
                Action.workspace_id == ws.id, Action.status.in_(("proposed", "running"))
            )
        ):
            desk.actions[action.incident_id] = action
        last = await session.scalar(
            select(func.max(Incident.number)).where(Incident.workspace_id == ws.id)
        )
        desk.next_number = (last or 0) + 1
        return desk

    def add_credential(self, credential: Credential) -> None:
        self.credentials[credential.id] = credential
        self.by_key[credential.key] = credential
        self.by_fingerprint[credential.fingerprint] = credential

    async def finish(self, *, announce: bool = True) -> None:
        """Write everything, then tell the browsers and the company's own systems."""
        if self.state is not None:
            flag_modified(self.state, "story")  # changed in place, which the ORM cannot see
        await self.session.flush()
        if announce:
            for case in self.changed.values():
                await publish(
                    self.session,
                    self.ws.id,
                    {
                        "type": "case.changed",
                        "id": str(case.id),
                        "number": case.number,
                        "kind": case.kind,
                        "status": case.status,
                        "severity": case.severity,
                    },
                )
        if self.ws.webhook_url:
            for number, event in enumerate(self.outbox):
                await enqueue(
                    self.session,
                    WEBHOOK_JOB,
                    {"workspaceId": str(self.ws.id), "event": event},
                    dedupe_key=f"webhook:{event['caseId']}:{event['type']}:{event['at']}:{number}",
                    max_attempts=6,
                )
        self.changed.clear()
        self.outbox.clear()

    # -- small helpers ----------------------------------------------------------------------------

    def hours(self, at: datetime) -> float:
        """Hours since the first Monday of the simulated company."""
        assert self.state is not None
        return (at - self.state.start_at).total_seconds() / 3600

    def moment(self, at: datetime) -> datetime:
        """The steps of a simulated case take a second each. Real ones happen at once, and none of
        them may lie in the future."""
        return at if self.ws.is_simulated else min(at, utcnow())

    def line(self) -> float:
        """The evidence that raises an alarm, log10."""
        return alarm_line(len(self.credentials), self.policy.false_alarms_per_month)

    def clock(self, at: datetime) -> str:
        return words.clock(at, self.ws.utc_offset_minutes)

    def users(self, credential: Credential) -> list[Actor]:
        return [a for (c, _), a in self.actors.items() if c == credential.id]

    def services(self, credential: Credential, now: datetime) -> list[str]:
        """Who would stand still without the key: our own users of the last week."""
        week = now - timedelta(days=7)
        return [
            a.name
            for a in self.users(credential)
            if a.standing == "ours"
            and a.last_seen_at >= week
            and (a.kind == "service" or not self.ws.is_simulated)
        ]

    def case_of(
        self, *, credential: Credential | None = None, secret: Secret | None = None
    ) -> Incident | None:
        for case in self.cases.values():
            if credential is not None and case.credential_id == credential.id:
                return case
            if secret is not None and case.secret_id == secret.id:
                return case
        return None

    def key_of(self, case: Incident) -> Credential | None:
        return self.credentials.get(case.credential_id) if case.credential_id else None

    def tell(
        self,
        case: Incident,
        at: datetime,
        kind: str,
        text: Text,
        *,
        by: str = KASHIF,
        **data: Any,
    ) -> None:
        """Write a step into the case. `data` holds the numbers behind the sentence."""
        self.session.add(
            IncidentEvent(
                incident_id=case.id,
                at=self.moment(at),
                kind=kind,
                by=by,
                text_en=text.en,
                text_ar=text.ar,
                data=data,
            )
        )
        self.changed[case.id] = case

    def report(self, case: Incident, kind: str, at: datetime, **more: Any) -> None:
        """For the webhook of the company."""
        self.outbox.append(
            {
                "type": kind,
                "caseId": str(case.id),
                "number": case.number,
                "severity": case.severity,
                "at": at.isoformat(),
                **more,
            }
        )

    # -- what is known ----------------------------------------------------------------------------

    def around(self, credential: Credential, now: datetime) -> Surroundings:
        return surroundings(self.ws, credential, now, self.services(credential, now))

    async def leaks_of(self, credential: Credential) -> list[Secret]:
        rows = await self.session.scalars(
            select(Secret).where(
                Secret.credential_id == credential.id, Secret.status.in_(("open", "rotating"))
            )
        )
        return list(rows)

    async def plan(
        self, credential: Credential, now: datetime
    ) -> tuple[PlanOut, Decision, str | None]:
        """The options with their expected costs, as things stand now, and the rule of the policy
        that wants a person's yes to the best one, if any."""
        leaks = [s for s in await self.leaks_of(credential) if s.verdict == "leak"]
        place = "public" if any(s.is_public for s in leaks) else "internal" if leaks else "none"
        hazard = HAZARD[place]
        hours = max(((now - s.leaked_at).total_seconds() / 3600 for s in leaks), default=0.0)
        users = self.users(credential)
        suspicious = any(a.standing != "ours" for a in users)
        alarmed = any(a.standing == "stranger" for a in users)
        evidence = credential.log_odds if suspicious and credential.log_odds > 0 else None
        present = stranger_probability(evidence, hazard, hours)
        around, services = self.around(credential, now), self.services(credential, now)
        decision = decide(
            worth=around.reach.total,
            present=present,
            hazard=hazard,
            downtime_at=around.downtime_at,
            services=len(services),
            can_overlap=credential.can_overlap,
        )
        why = self.why_ask(decision, present, alarmed=alarmed)
        if why is None and self.is_held(credential):
            why = "visitor"
        options = []
        for option in decision.options:
            at = now + timedelta(hours=option.hours)
            detail = words.option_detail(option.kind, services, option.hours, self.clock(at))
            options.append(
                OptionOut(
                    kind=option.kind,  # type: ignore[arg-type]
                    title=words.TITLES[option.kind],
                    detail=detail,
                    downtime_cost=round(option.downtime),
                    theft_cost=round(option.theft),
                    total=round(option.total),
                    at=at,
                    possible=option.possible,
                )
            )
        plan = PlanOut(
            at=now,
            stranger_probability=round(present, 5),
            value_at_risk=round(around.reach.total),
            options=options,
            recommended=decision.best,  # type: ignore[arg-type]
            curve=[
                CurvePoint(hour=h, downtime_cost=round(d), theft_cost=round(t))
                for h, d, t in decision.curve
            ],
            alone=why is None,
            why_ask=words.WHY_ASK[why] if why else None,
        )
        return plan, decision, why

    def is_held(self, credential: Credential) -> bool:
        case = self.case_of(credential=credential)
        return credential.id in self.held or (case is not None and bool(case.plan.get("hold")))

    def why_ask(self, decision: Decision, present: float, *, alarmed: bool) -> str | None:
        """The one place that decides whether Kashif may act by itself. None: it may."""
        best = decision.option(decision.best)
        if best.downtime > self.policy.max_downtime_cost:
            return "costs_more"
        if best.kind == "rotate":
            return None if self.policy.rotate_alone else "policy_rotate"
        if not self.policy.revoke_alone:
            return "policy_revoke"
        # Without a stranger there is time to ask before a service is stopped on purpose.
        hurry = alarmed or present >= 0.5
        return None if hurry or best.downtime < 100 else "no_hurry"

    # -- opening a case ---------------------------------------------------------------------------

    def new_case(self, kind: str, at: datetime, severity: str, **links: Any) -> Incident:
        case = Incident(
            id=uuid.uuid4(),
            workspace_id=self.ws.id,
            number=self.next_number,
            kind=kind,
            severity=severity,
            status="open",
            opened_at=at,
            plan={},
            summary={},
            outcome={},
            **links,
        )
        self.next_number += 1
        self.session.add(case)
        self.cases[case.id] = case
        return case

    async def leak_found(
        self, secret: Secret, place: Occurrence, repo: Repo, at: datetime
    ) -> Incident:
        """A finding that counts as real: open a case, or add the new place to the open one."""
        credential = self.credentials.get(secret.credential_id) if secret.credential_id else None
        case = self.case_of(credential=credential) if credential else self.case_of(secret=secret)
        if case is not None:
            text = words.found_again(repo.name, place.path, repo.is_public)
            self.tell(case, at, "found", text, repository=repo.name, path=place.path)
            if case.secret_id is None:
                case.secret_id = secret.id
            if credential is not None and repo.is_public:
                await self.propose(case, at + timedelta(seconds=2))
            return case
        worth = self.around(credential, at).reach.total if credential else None
        severity = severity_of(public=secret.is_public, alarm=False, worth=worth)
        case = self.new_case(
            "leak",
            at,
            severity,
            secret_id=secret.id,
            credential_id=credential.id if credential else None,
        )
        await self.session.flush()
        age = at - secret.leaked_at
        text = words.found(repo.name, place.path, place.author, repo.is_public, age)
        self.tell(case, at, "found", text, repository=repo.name, path=place.path, line=place.line)
        strongest = [r for r in secret.reasons if float(r["weight"]) > 0]
        text = words.judged(secret.probability, reason_texts(strongest, 2))
        self.tell(case, at + timedelta(seconds=1), "facts", text, probability=secret.probability)
        self.report(
            case, "case.opened", at, rule=secret.rule, mask=secret.mask, repository=repo.name
        )
        await self.investigate(case, at + timedelta(seconds=2))
        return case

    async def investigate(self, case: Incident, at: datetime) -> None:
        """Who uses it, is one of them a stranger, what does it open?"""
        credential = self.key_of(case)
        if credential is None:
            self.tell(case, at, "used_by", words.UNKNOWN_KEY)
            await self.propose(case, at + timedelta(seconds=1))
            return
        services = self.services(credential, at)
        calls = float(credential.watch.get("calls", 0.0))
        text = words.used_by(services, calls)
        self.tell(case, at, "used_by", text, services=services, callsPerHour=round(calls))
        if case.alarm_at is None:
            watched = credential.watch.get("watched", {})
            new = [a for a in self.users(credential) if a.key in watched]
            text = words.NO_STRANGER
            if new and credential.log_odds > 0.3:
                oddest = max(new, key=lambda a: float(watched[a.key]["net"]))
                text = words.newcomer(oddest.network, credential.log_odds, self.line())
            self.tell(
                case,
                at + timedelta(seconds=1),
                "evidence",
                text,
                logOdds=round(credential.log_odds, 2),
            )
        around = self.around(credential, at)
        worth = {p.key: p.probability * around.names[p.key][2] for p in around.reach.places}
        top = sorted((k for k in worth if worth[k] > 0), key=lambda k: -worth[k])[:3]
        self.tell(
            case,
            at + timedelta(seconds=2),
            "opens",
            words.opens([around.names[k][0] for k in top], around.reach.total),
            total=round(around.reach.total),
            places=len(worth),
        )
        await self.propose(case, at + timedelta(seconds=4))

    async def alarm(
        self,
        credential: Credential,
        actor: Actor,
        evidence: Evidence,
        at: datetime,
        *,
        said_by: str | None = None,
    ) -> Incident:
        """The evidence against one user of a key has crossed the line, or a person said so."""
        actor.standing = "stranger"
        entry = credential.watch.get("watched", {}).get(actor.key, {})
        case = self.case_of(credential=credential)
        known = case is not None
        if case is None:
            case = self.new_case("stranger", at, "critical", credential_id=credential.id)
            await self.session.flush()
        case.severity, case.alarm_at = "critical", case.alarm_at or at
        calls, probes, denied = (int(entry.get(k, 0)) for k in ("calls", "probes", "denied"))
        self.tell(
            case,
            at,
            "alarm",
            words.marked(said_by, actor.network)
            if said_by
            else words.alarm(actor.network, evidence.total, calls, probes, denied),
            by=said_by or KASHIF,
            actorId=str(actor.id),
            logOdds=round(evidence.total, 2),
            network=round(evidence.network, 2),
            probing=round(evidence.probing, 2),
            refused=round(evidence.refused, 2),
            volume=round(evidence.volume, 2),
        )
        self.report(case, "case.alarm", at, key=credential.name, network=actor.network)
        if known:
            await self.propose(case, at + timedelta(seconds=2))
        else:
            await self.investigate(case, at + timedelta(seconds=1))
        return case

    # -- deciding ---------------------------------------------------------------------------------

    async def propose(self, case: Incident, at: datetime) -> None:
        """Weigh the options again and act, or ask for a yes."""
        credential, current = self.key_of(case), self.actions.get(case.id)
        kind: str = "revoke"
        why: str | None = "unknown_users"
        if credential is not None:
            plan, decision, why = await self.plan(credential, at)
            kind = decision.best
            running = current is not None and current.status == "running"
            if running and current is not None and current.kind in (kind, "revoke"):
                return  # already on its way
            hold = self.is_held(credential)
            case.plan = {**plan.model_dump(mode="json"), **({"hold": True} if hold else {})}
            costs = {o.kind: round(o.total) for o in decision.options if o.possible}
            self.tell(case, at, "options", words.compared(costs, kind), costs=costs, best=kind)
        if current is not None:
            current.status, current.done_at = "replaced", at
            del self.actions[case.id]
        action = self._new_action(case, kind, at, why)
        at += timedelta(seconds=1)
        if why is not None:
            case.status = "waiting"
            self.tell(case, at, "asked", words.asked(kind, why))
            self.report(case, "case.waiting", at, action=kind)
        else:
            await self.start(case, action, KASHIF, at)

    def _new_action(self, case: Incident, kind: str, at: datetime, why: str | None) -> Action:
        action = Action(
            id=uuid.uuid4(),
            workspace_id=self.ws.id,
            incident_id=case.id,
            kind=kind,
            status="proposed",
            proposed_at=self.moment(at),
            why_ask=why,
            data={},
        )
        self.session.add(action)
        self.actions[case.id] = action
        return action

    async def choose(self, case: Incident, kind: str, by: str, at: datetime) -> None:
        """A person has decided. The choice may differ from the proposal."""
        action = self.actions.get(case.id)
        if action is not None and (action.status == "running" or action.kind != kind):
            action.status, action.done_at = "replaced", at
            action = None
        if action is None:
            credential = self.key_of(case)
            if credential is not None:
                plan, _, _ = await self.plan(credential, at)
                case.plan = plan.model_dump(mode="json")
            action = self._new_action(case, kind, at, None)
        await self.start(case, action, by, at)

    async def start(self, case: Incident, action: Action, by: str, at: datetime) -> None:
        credential, at = self.key_of(case), self.moment(at)
        action.status, action.decided_at, action.decided_by = "running", at, by
        case.status = "working"
        self.tell(case, at, "decided", words.decided(action.kind, by), by=by)
        subject = credential.name if credential else f"No. {case.number:04d}"
        await record(
            self.session,
            self.ws,
            by,
            "case.decided",
            f"{subject}: {words.TITLES[action.kind].en}",
            at=at,
            data={"case": case.number, "action": action.kind},
        )
        self.report(case, "action.requested", at, action=action.kind, key=subject)
        at += timedelta(seconds=1)
        if not self.ws.is_simulated:
            told = words.COMPANY_TOLD if self.ws.webhook_url else words.NOBODY_TOLD
            self.tell(case, at, "started", told)
            return
        if credential is None:
            action.due_at = at + timedelta(hours=self._chance(action).uniform(0.5, 2.5))
            self.tell(case, at, "started", words.AUTHOR_TOLD)
            return
        if action.kind == "revoke":
            action.due_at = at + timedelta(minutes=1)
        elif action.kind == "rotate":
            services = self.services(credential, at)
            action.due_at = at + timedelta(hours=switch_hours(len(services)))
            steps = [
                [name, (at + timedelta(hours=0.5 * (i + 1))).isoformat()]
                for i, name in enumerate(services)
            ]
            action.data = {"steps": steps, "moved": 0}
            credential.status = "rotating"
            self.tell(case, at, "started", words.NEW_KEY)
        else:
            option = next((o for o in case.plan.get("options", ()) if o["kind"] == "wait"), None)
            due = datetime.fromisoformat(option["at"]) if option else at + timedelta(hours=1)
            action.due_at = max(due, at + timedelta(minutes=1))
            self.tell(case, at, "started", words.waits_until(self.clock(action.due_at)))
        if action.kind != "revoke":
            for secret in await self.leaks_of(credential):
                secret.status = "rotating"

    def _chance(self, action: Action) -> random.Random:
        return random.Random(f"{action.kind}:{action.proposed_at.isoformat()}")

    # -- carrying out (simulated company only) ----------------------------------------------------

    async def carry_on(self, now: datetime) -> None:
        """Everything that is due: answers of the colleague, services that moved, keys that die."""
        waiting = sorted(self.actions.items(), key=lambda i: i[1].due_at or i[1].proposed_at)
        for case_id, proposed in waiting:
            case = self.cases.get(case_id)
            if case is None or self.actions.get(case_id) is not proposed:
                continue
            if proposed.status == "proposed":
                await self._colleague(case, proposed, now)
            action = self.actions.get(case_id)
            if action is not None and action.status == "running":
                await self._progress(case, action, now)
        for case in [c for c in self.cases.values() if c.kind == "decoy"]:
            if now - case.opened_at > timedelta(hours=20):
                await self.close(case, "handled", COLLEAGUE, now)

    async def _colleague(self, case: Incident, action: Action, now: datetime) -> None:
        """In the demo somebody answers after a while, as in any office."""
        chance = self._chance(action)
        urgent = case.severity == "critical"
        hours = chance.uniform(0.7, 2.0) if urgent else chance.uniform(1.0, 6.0)
        if self.live:  # leave some time to a visitor who wants to decide
            hours = hours * 3 + (18 if case.plan.get("hold") else 0)
        answer = action.proposed_at + timedelta(hours=hours)
        local = (answer + timedelta(minutes=self.ws.utc_offset_minutes)).hour
        if not urgent and not 8 <= local < 20:
            answer += timedelta(hours=(8 - local) % 24)
        if answer > now:
            return
        secret = await self.session.get(Secret, case.secret_id) if case.secret_id else None
        if secret is not None and secret.truth is False:
            await self.close(case, "false_alarm", COLLEAGUE, answer)
            return
        credential = self.key_of(case)
        if credential is not None and case.alarm_at is not None and secret is None:
            strangers = [a for a in self.users(credential) if a.standing == "stranger"]
            if strangers and not any(a.truth for a in strangers):
                for actor in strangers:
                    self.trust(case, credential, actor, COLLEAGUE, answer)
                await self.close(case, "false_alarm", COLLEAGUE, answer + timedelta(minutes=1))
                return
        await self.choose(case, action.kind, COLLEAGUE, answer)

    def trust(
        self, case: Incident | None, credential: Credential, actor: Actor, by: str, at: datetime
    ) -> None:
        """This user is one of ours after all."""
        actor.standing, actor.trusted_by = "ours", by
        credential.watch = forget(credential.watch, [actor.key])
        credential.log_odds = 0.0
        if case is not None:
            self.tell(case, at, "note", words.stranger_was_ours(by, actor.network), by=by)

    async def _progress(self, case: Incident, action: Action, now: datetime) -> None:
        steps = action.data.get("steps", [])
        moved = int(action.data.get("moved", 0))
        while moved < len(steps) and datetime.fromisoformat(steps[moved][1]) <= now:
            name, at = steps[moved]
            moved += 1
            text = words.moved(name, len(steps) - moved)
            self.tell(case, datetime.fromisoformat(at), "moved", text, service=name)
            action.data = {**action.data, "moved": moved}
        if action.due_at is not None and action.due_at <= now:
            await self._key_dies(case, action, action.due_at)

    async def _key_dies(self, case: Incident, action: Action, at: datetime) -> None:
        assert self.world is not None
        credential, by = self.key_of(case), action.decided_by or KASHIF
        action.status, action.done_at = "done", at
        self.actions.pop(case.id, None)
        if credential is None:
            secret = await self.session.get_one(Secret, case.secret_id)
            secret.status, secret.closed_at = "revoked", at
            self.tell(case, at, "revoked", words.revoked(True, []))
            await self.close(case, "handled", by, at + timedelta(seconds=2))
            return
        prepared, hour = action.kind == "rotate", self.hours(at)
        services = self.services(credential, at)
        case.outcome = self._outcome(case, credential, hour, prepared)
        if case.plan.get("hold"):
            case.outcome["visitor"] = True  # the pace was not Kashif's, so it is not graded
        self.world.kill(credential.key, hour, prepared=prepared)
        strangers = [  # those who had the key before this one were locked out back then
            a
            for a in self.users(credential)
            if a.standing == "stranger"
            and (credential.rotated_at is None or a.first_seen_at > credential.rotated_at)
        ]
        self.replace_value(credential, at)
        self.tell(case, at, "revoked", words.revoked(prepared, services))
        for actor in strangers:
            if actor.truth:
                text = words.locked_out(at - actor.first_seen_at)
                self.tell(case, at + timedelta(seconds=1), "revoked", text)
            else:  # the alarm was wrong, as somebody finds out soon
                actor.standing, actor.trusted_by = "ours", COLLEAGUE
                text = words.stranger_was_ours(COLLEAGUE, actor.network)
                self.tell(case, at + timedelta(minutes=30), "note", text, by=COLLEAGUE)
        for secret in await self.leaks_of(credential):
            secret.status, secret.closed_at = "revoked", at
        await record(
            self.session,
            self.ws,
            by,
            "key.rotated" if prepared else "key.revoked",
            credential.name,
            at=at,
            data={"case": case.number},
        )
        await self.close(case, "handled", by, at + timedelta(seconds=2))

    def replace_value(self, credential: Credential, at: datetime) -> None:
        """The vault has a new value for this key; only its fingerprint comes here."""
        assert self.world is not None
        gone = [a.key for a in self.users(credential) if a.standing == "stranger"]
        self.by_fingerprint.pop(credential.fingerprint, None)
        credential.generation = self.world.generation(credential.key, self.hours(at) + 1e-3)
        value = key_value(self.world.seed, credential.key, credential.generation)
        credential.fingerprint = fingerprint_of(credential.rule, value, self.secret_key)
        credential.mask = scanner.mask_of(value)
        credential.status, credential.rotated_at, credential.log_odds = "active", at, 0.0
        credential.watch = forget(credential.watch, gone)
        self.by_fingerprint[credential.fingerprint] = credential

    def _outcome(
        self, case: Incident, credential: Credential, died: float, prepared: bool
    ) -> dict[str, Any]:
        """What this decision cost in truth, and what two common habits would have cost."""
        assert self.world is not None
        worth = self.around(credential, case.opened_at).reach.total
        found = self.hours(case.opened_at)
        starts = [
            float(t["start"])
            for t in self.world.story["thefts"]
            if t["key"] == credential.key and self.world.stolen(t) == credential.generation
        ]

        def stolen(until: float) -> float:
            """Taken after the case was opened; what was gone before is nobody's decision."""
            shares = (taken(until - s) - taken(max(0.0, found - s)) for s in starts if s < until)
            return worth * sum(shares)

        return {
            "kashif": [0.0 if prepared else downtime(credential.key, died), stolen(died)],
            "at_once": [downtime(credential.key, found), 0.0],
            "ticket": [0.0, stolen(found + TICKET_HOURS)],
        }

    async def knocked(self, credential: Credential, actor: Actor, calls: int, at: datetime) -> None:
        """Somebody still tries a key that is dead. Worth one line in the case that killed it."""
        case = await self.session.scalar(
            select(Incident)
            .where(Incident.credential_id == credential.id, Incident.status == "closed")
            .order_by(Incident.closed_at.desc())
            .limit(1)
        )
        if case is None or case.closed_at is None or case.outcome.get("knocked"):
            return
        if not timedelta(0) <= at - case.closed_at <= timedelta(days=3):
            return
        case.outcome = {**case.outcome, "knocked": True}
        self.tell(case, at, "refused_calls", words.knocked(calls, actor.network), calls=calls)

    # -- closing ----------------------------------------------------------------------------------

    async def close(self, case: Incident, reason: str, by: str, at: datetime) -> None:
        at = self.moment(at)
        action = self.actions.pop(case.id, None)
        if action is not None:
            done = reason == "handled" and action.status == "running"
            action.status, action.done_at = "done" if done else "refused", at
        secret = await self.session.get(Secret, case.secret_id) if case.secret_id else None
        alive: timedelta | None = None
        if secret is not None:
            if secret.status in ("open", "rotating"):
                secret.status = "false_alarm" if reason == "false_alarm" else "revoked"
            secret.closed_at = secret.closed_at or at
            alive = secret.closed_at - secret.leaked_at
        case.status, case.closed_at = "closed", at
        self.cases.pop(case.id, None)
        self.tell(
            case, at, "closed", words.closed(reason, by, alive, case.kind), by=by, reason=reason
        )
        self.report(case, "case.closed", at, reason=reason)
        number = f"No. {case.number:04d}"
        data = {"reason": reason}
        await record(self.session, self.ws, by, "case.closed", number, at=at, data=data)

    async def first_day(self, at: datetime) -> None:
        """Kashif has just been installed and has read the whole history: one case per open leak."""
        await record(self.session, self.ws, KASHIF, "installed", self.ws.name, at=at)
        rows = await self.session.execute(
            select(Secret, Occurrence, Repo)
            .join(Occurrence, Occurrence.secret_id == Secret.id)
            .join(Repo, Repo.id == Occurrence.repo_id)
            .where(
                Secret.workspace_id == self.ws.id,
                Secret.status == "open",
                Secret.verdict == "leak",
            )
            .order_by(Secret.leaked_at, Occurrence.at)
        )
        for number, (secret, place, repo) in enumerate(rows.all()):
            await self.leak_found(secret, place, repo, at + timedelta(seconds=7 * number))
