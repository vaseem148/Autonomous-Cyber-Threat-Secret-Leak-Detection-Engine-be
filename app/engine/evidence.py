"""Is a stranger using this key? The answer is a bet whose stake grows with every hour.

Whenever a key is used from somewhere new, two stories compete: "one of ours, in a new place" and
"a thief who started in this hour". The evidence is how much better the second story predicts what
the log shows: where the new user comes from, how much it looks around, how often it is refused and
how much data it takes. Calls are added up over the whole stay of that user, so a service that is
merely misconfigured cannot collect evidence by failing in the same way every hour.

If nobody steals anything, such a bet does not win on average: its expected value stays at one. One
bet starts per key and hour. So the expected number of bets that ever reach an odds of A to 1 is at
most (keys x hours) / A, and an alarm line at `keys x 730 / n` promises at most n false alarms a
month. (Shin, Ramdas and Rinaldo, "E-detectors", 2022.) The promise is as good as the numbers in the
first story, which is why the demo counts the false alarms against the truth.

Everything here is in log10: 4.0 reads "10,000 to 1".
"""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

HOURS_PER_MONTH = 730
LN10 = math.log(10)

# Where new users of a key come from: our own ones, and thieves. Assumptions, stated in the README.
OURS_FROM = {"cloud": 0.55, "office": 0.20, "home": 0.18, "hosting": 0.04, "hidden": 0.03}
THIEF_FROM = {"cloud": 0.15, "office": 0.02, "home": 0.23, "hosting": 0.35, "hidden": 0.25}
OURS_NEW_COUNTRY, THIEF_NEW_COUNTRY = 0.12, 0.75
THIEF_IS_NEW = 0.9  # the others hide behind a user that we already know
CONCENTRATION = 10.0  # how much the habits of our own new users differ from each other
LOOKS = (2.0, 3.0)  # Beta distribution of the share of looking around, and of refusals, of a thief
CALM = 0.5  # half of the thieves behave like one of ours, so calm behaviour proves little
LEARN_HOURS = 24 * 7  # in the first week of a key everybody is taken for one of ours
TRUST_AFTER_HOURS = 24 * 7  # a new user that stayed calm for a week counts as ours ...
TRUST_AFTER_USE = 12  # ... if it was there in at least so many hours
FORGET_AFTER_HOURS = 24 * 3  # a new user that left; a new bet starts if it comes back
MEMORY = 24 * 14  # hours over which the usual habits of a key are averaged


@dataclass(frozen=True)
class Seen:
    """What one user of a key did in one hour."""

    actor: str
    ours: bool
    network_kind: str
    country: str
    calls: int
    probes: int = 0
    denied: int = 0
    mb: float = 0.0


@dataclass(frozen=True)
class Evidence:
    network: float = 0.0
    probing: float = 0.0
    refused: float = 0.0
    volume: float = 0.0

    @property
    def total(self) -> float:
        return self.network + self.probing + self.refused + self.volume


@dataclass
class Reading:
    """The result for one key: the most suspicious user, the evidence against it, and the new
    state, to be kept when the hour is over."""

    actor: str | None
    evidence: Evidence
    state: dict[str, Any]
    trusted: list[str] = field(default_factory=list)  # new users that have now proven themselves

    @property
    def log_odds(self) -> float:
        return max(0.0, self.evidence.total)


def alarm_line(keys: int, false_alarms_per_month: float) -> float:
    """log10 of the odds that keep the promise for all keys together."""
    return math.log10(max(keys, 1) * HOURS_PER_MONTH / false_alarms_per_month)


def network_evidence(kind: str, new_country: bool, new_users_per_hour: float) -> float:
    """A new user arrived. The rarer our own new users are, the more it says."""
    ours = new_users_per_hour * OURS_FROM[kind]
    thief = THIEF_IS_NEW * THIEF_FROM[kind]
    ours *= OURS_NEW_COUNTRY if new_country else 1 - OURS_NEW_COUNTRY
    thief *= THIEF_NEW_COUNTRY if new_country else 1 - THIEF_NEW_COUNTRY
    return math.log10(thief / ours)


def _log_beta(a: float, b: float) -> float:
    return math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)


def share_evidence(hits: int, calls: int, usual: float) -> float:
    """`hits` of `calls` were unusual ones; `usual` is their share among our own users.

    Both stories leave the true share open (a Beta distribution), so a thousand calls are not a
    thousand independent proofs."""
    if calls <= 0:
        return 0.0
    hits = min(max(hits, 0), calls)
    usual = min(max(usual, 0.004), 0.4)
    a, b = usual * CONCENTRATION, (1 - usual) * CONCENTRATION
    ours = _log_beta(hits + a, calls - hits + b) - _log_beta(a, b)
    thief = _log_beta(hits + LOOKS[0], calls - hits + LOOKS[1]) - _log_beta(*LOOKS)
    if hits / calls <= usual:
        return math.log10(CALM + (1 - CALM) * math.exp(min(thief - ours, 0.0)))
    gain = thief - ours
    return (math.log(CALM + (1 - CALM) * math.exp(gain)) if gain < 500 else gain) / LN10


def volume_evidence(mb_per_hour: float, usual_mb_per_hour: float) -> float:
    """Data that left per hour, compared with all of our own use together (log-normal in both
    stories)."""
    x = math.log((mb_per_hour + 0.5) / (usual_mb_per_hour + 0.5))
    ours = math.exp(-((x + 0.7) ** 2) / 2)
    thief = math.exp(-(((x - 1.2) / 1.2) ** 2) / 2) / 1.2
    return min(math.log10(CALM + (1 - CALM) * thief / max(ours, 1e-12)), 3.0)


def new_state() -> dict[str, Any]:
    return {
        "hours": 0,
        "probing": 0.01,
        "refused": 0.005,
        "mb": 0.0,
        "calls": 0.0,
        "countries": [],
        "watched": {},
    }


def new_entry(network: float, *, age: float = 0.0) -> dict[str, float]:
    """What is kept about one new user of a key: hours with calls, hours since the first and since
    the last call, and the sums of everything it did."""
    return {
        "net": network,
        "calls": 0,
        "probes": 0,
        "denied": 0,
        "mb": 0.0,
        "hours": 0.0,
        "age": age,
        "idle": 0.0,
    }


def read_hour(
    state: Mapping[str, Any],
    seen: Sequence[Seen],
    *,
    new_users_per_hour: float,
    part: float = 1.0,
) -> Reading:
    """Evidence after the calls in `seen`, which are all calls of this hour so far.

    `part` is the share of the hour that has passed. The caller keeps `state` only for finished
    hours, so an hour can be read again and again while it fills up."""
    hours = int(state.get("hours", 0))
    learning = hours < LEARN_HOURS
    countries = set(state.get("countries", ()))
    watched: dict[str, dict[str, float]] = {k: dict(v) for k, v in state["watched"].items()}
    trusted: list[str] = []
    ours = [s for s in seen if s.ours or learning]
    for stay in watched.values():
        stay["age"] += part
        stay["idle"] += part

    for s in seen:
        if s.ours or learning:
            if s.actor in watched or (learning and not s.ours):
                watched.pop(s.actor, None)
                trusted.append(s.actor)
            continue
        entry = watched.get(s.actor)
        if entry is None:
            start = network_evidence(s.network_kind, s.country not in countries, new_users_per_hour)
            entry = watched[s.actor] = new_entry(start, age=part)
        entry["calls"] += s.calls
        entry["probes"] += s.probes
        entry["denied"] += s.denied
        entry["mb"] += s.mb
        entry["hours"] += part
        entry["idle"] = 0.0
    watched = {k: e for k, e in watched.items() if e["idle"] < FORGET_AFTER_HOURS}

    best: tuple[float, str, Evidence] | None = None
    for actor, entry in watched.items():
        present = max(entry["hours"], 0.25)
        evidence = Evidence(
            network=entry["net"],
            probing=share_evidence(
                int(entry["probes"]), int(entry["calls"]), float(state["probing"])
            ),
            refused=share_evidence(
                int(entry["denied"]), int(entry["calls"]), float(state["refused"])
            ),
            volume=volume_evidence(entry["mb"] / present, float(state["mb"])),
        )
        if best is None or evidence.total > best[0]:
            best = (evidence.total, actor, evidence)

    calls = sum(s.calls for s in ours)
    weight = 1 / min(hours + 1, MEMORY)
    following = {
        "hours": hours + 1,
        "probing": _blend(state["probing"], sum(s.probes for s in ours), calls, weight),
        "refused": _blend(state["refused"], sum(s.denied for s in ours), calls, weight),
        "mb": float(state["mb"]) * (1 - weight) + sum(s.mb for s in ours) * weight,
        "calls": float(state.get("calls", 0.0)) * (1 - weight) + calls * weight,
        "countries": sorted(countries | {s.country for s in ours}),
        "watched": watched,
    }
    if best is None:
        return Reading(None, Evidence(), following, trusted)
    return Reading(best[1], best[2], following, trusted)


def _blend(old: float, hits: int, calls: int, weight: float) -> float:
    if calls == 0:
        return float(old)
    return float(old) * (1 - weight) + hits / calls * weight


def grown_quiet(state: Mapping[str, Any], line: float) -> list[str]:
    """New users that have been calm for so long that they count as ours from now on."""
    quiet = []
    for actor, entry in state["watched"].items():
        evidence = entry["net"] + share_evidence(
            int(entry["probes"]), int(entry["calls"]), float(state["probing"])
        )
        stayed = entry["age"] >= TRUST_AFTER_HOURS and entry["hours"] >= TRUST_AFTER_USE
        if stayed and evidence < line - 0.5:
            quiet.append(actor)
    return quiet


def forget(state: Mapping[str, Any], actors: Sequence[str]) -> dict[str, Any]:
    """The state without these users: they are ours, or the key they had is dead."""
    watched = {k: v for k, v in state["watched"].items() if k not in set(actors)}
    return {**state, "watched": watched}


# -- from evidence to probability -----------------------------------------------------------------

# How soon somebody uses a leaked key, per hour. Assumptions, stated in the README: bots read every
# public commit, while inside a company it takes a curious or careless person.
HAZARD = {"public": 0.12, "internal": 0.0008, "none": 0.000003}
UNSEEN = 1 - THIEF_IS_NEW


def stranger_probability(log_evidence: float | None, hazard: float, hours_leaked: float) -> float:
    """Evidence says how well a thief explains the log; the hazard says how likely one was to begin
    with. `None`: nobody new has been seen."""
    hidden = (1 - math.exp(-hazard * max(hours_leaked, 0.0))) * UNSEEN
    if log_evidence is None:
        return hidden
    odds = hazard * 10 ** min(log_evidence, 30.0)
    return 1 - (1 - odds / (1 + odds)) * (1 - hidden)
