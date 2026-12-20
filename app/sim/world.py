"""What happens at Falaj Delivery: who commits what, who uses which key, and who steals one.

Everything in an hour follows from the seed, the hour and the `story`: the thefts, dead keys and
outages so far. So the past can be computed again at any time, and what people decide (revoking a
key, starting an attack) changes the future and nothing else.

Times are hours since the company's first Monday, 00:00 local time, as floating point numbers.
"""

import math
import random
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace
from typing import Any

import numpy as np

from app.engine.decision import REPAIR_HOURS, downtime_cost
from app.scanner import corpus
from app.scanner.corpus import Planted, Snippet
from app.sim import company as co
from app.sim.company import KEY_BY_NAME, KEYS, KeySpec, RepoSpec

SEED = 20261
HOURS = 24 * 400  # how far our own people's moves are planned
GIVES_UP_AFTER = 3  # hours a thief keeps trying a dead key

# Chances of the demo's own story. The engine does not know them.
LEAKS_PER_DAY = 0.46
KNOWN_TO_VAULT = 0.64
IN_PUBLIC = 0.24
STOLEN = {True: (0.65, 3.0), False: (0.04, 24 * 12.0)}  # public? -> chance, mean hours until then
LOOKALIKE = 0.18
MOVE_EVERY = 24 * 42.0
MOVES_FROM = {"cloud": 0.50, "office": 0.18, "home": 0.24, "hosting": 0.05, "hidden": 0.03}
CLUMSY = 0.03  # of our own moves start with a wrong setting and many refusals


@dataclass(frozen=True)
class Who:
    key: str
    name: str
    kind: str
    network: str
    network_kind: str
    country: str
    agent: str
    thief: bool = False


@dataclass(frozen=True)
class Use:
    """What one user did with one key in one hour."""

    key: str
    who: Who
    ours: bool
    calls: int
    probes: int
    denied: int
    mb: float
    start: float = 0.0  # when in this hour it began, 0 to 1
    dead: bool = False  # with an old key that no longer works
    outage: bool = False  # our own service, refused because its key was switched off
    generation: int = 0  # of the stolen key; 0: whatever is valid

    def upto(self, part: float) -> "Use | None":
        """The share of it that has happened after `part` of the hour."""
        if part >= 1:
            return self
        if part <= self.start:
            return None
        share = (part - self.start) / (1 - self.start)
        return replace(
            self,
            calls=int(self.calls * share),
            probes=int(self.probes * share),
            denied=int(self.denied * share),
            mb=round(self.mb * share, 3),
        )


@dataclass(frozen=True)
class SimCommit:
    at: float
    repo: RepoSpec
    author: str
    message: str
    sha: str
    snippets: tuple[Snippet, ...]
    leaked_key: str | None = None  # key of the vault that is in it


def new_story() -> dict[str, Any]:
    """Thefts that have nothing to do with the code: phishing, a stolen laptop, a former colleague."""
    thefts = (
        ("maps", 26 * 24 + 13.4, "bot", "hosting"),
        ("warehouse-db", 63 * 24 + 2.9, "quiet", "hidden"),
        ("support-admin", 71 * 24 + 21.7, "quiet", "home"),
        ("sendgrid-mail", 88 * 24 + 2.3, "smash", "hosting"),
        ("aws-exports", 97 * 24 + 3.7, "smash", "hosting"),
        ("orders-replica", 109 * 24 + 23.1, "quiet", "hidden"),
        ("slack-bot", 118 * 24 + 19.2, "quiet", "home"),
        ("github-bot", 127 * 24 + 4.6, "smash", "cloud"),
        ("twilio-sms", 134 * 24 + 1.1, "bot", "hosting"),
    )
    story: dict[str, Any] = {"thefts": [], "moves": [], "dead": {}, "outages": [], "tally": {}}
    for key, start, style, network in thefts:
        add_theft(
            story, key=key, generation=0, start=start, style=style, network=network, via="other"
        )
    return story


def add_theft(
    story: dict[str, Any],
    *,
    key: str,
    generation: int,
    start: float,
    style: str,
    network: str,
    via: str,
    abroad: bool = False,
) -> dict[str, Any]:
    """`generation`: which value of the key was stolen; 0 is the one that is valid at `start`.

    Some quiet thieves sit in the country of the company and are hard to tell from a colleague, unless
    the thief has to be `abroad`."""
    number = len(story["thefts"]) + 1
    rng = random.Random(f"theft:{key}:{start:.3f}:{number}")
    name = {
        "hosting": rng.choice(co.HOSTING),
        "hidden": rng.choice(co.HIDDEN),
        "cloud": "Cloud region Frankfurt",
        "home": "Home internet",
        "office": "Office network",
    }[network]
    far = abroad or style != "quiet" or rng.random() < 0.7
    country = rng.choice(co.FAR) if far else "AE"
    theft = {
        "id": number,
        "key": key,
        "generation": generation,
        "start": round(start, 4),
        "end": round(start + (24 * 30 if style != "bot" else 24 * 12), 4),
        "style": style,
        "via": via,
        "who": asdict(
            Who(
                key=f"net-t{number}",
                name=name,
                kind="unknown",
                network=f"{name}, {country}",
                network_kind=network,
                country=country,
                agent=rng.choice(co.THIEF_AGENTS),
                thief=True,
            )
        ),
    }
    story["thefts"].append(theft)
    return theft


def key_value(seed: int, key: str, generation: int) -> str:
    """The secret itself. It exists only inside the simulation and is never stored."""
    return corpus.new_secret(random.Random(f"{seed}:{key}:{generation}"), KEY_BY_NAME[key].rule)


def is_weekend(hour: float) -> bool:
    return int(hour // 24) % 7 >= 5


def shape(service: str, hour: float) -> float:
    """How busy a service is in this hour, 1.0 on average."""
    _, kind = co.SERVICES[service]
    factor = co.WEEKEND[kind] if is_weekend(hour) else 1.0
    return co.DAY_SHAPE[kind][int(hour) % 24] * factor


WEEK_COST: dict[str, list[float]] = {
    s: [cost * shape(s, h) for h in range(168)] for s, (cost, _) in co.SERVICES.items()
}


def downtime(key: str, hour: float) -> float:
    """What it costs, AED, when this key dies at this moment and nobody was prepared."""
    spec = KEY_BY_NAME[key]
    if spec.environment != "production":
        return 0.0
    return sum(downtime_cost(WEEK_COST[s], hour % 168) for s in spec.services)


class World:
    def __init__(self, seed: int, story: dict[str, Any]) -> None:
        self.seed, self.story = seed, story
        self.pairs = [(spec, s) for spec in KEYS for s in spec.services]
        self.base = np.array([spec.calls / len(spec.services) for spec, _ in self.pairs])
        self.mb = np.array([spec.mb_per_call for spec, _ in self.pairs])
        self.shapes = np.array([[shape(s, h) for h in range(168)] for _, s in self.pairs])
        self.services = [
            Who(
                key=s,
                name=s,
                kind="service",
                network=co.CLOUD,
                network_kind="cloud",
                country="AE",
                agent=f"{s}/{2 + i % 5}.{i % 9}",
            )
            for i, (_, s) in enumerate(self.pairs)
        ]
        self.planned = {spec.key: self._moves(i, spec) for i, spec in enumerate(KEYS)}

    # -- keys -------------------------------------------------------------------------------------

    def generation(self, key: str, hour: float) -> int:
        """Keys are replaced whenever one dies; the number counts them."""
        return 1 + sum(1 for _, died in self.story["dead"].get(key, ()) if died <= hour)

    def died(self, key: str, generation: int) -> float:
        for number, hour in self.story["dead"].get(key, ()):
            if number == generation:
                return float(hour)
        return math.inf

    def stolen(self, theft: dict[str, Any]) -> int:
        """Which value of the key the thief has."""
        return int(theft["generation"]) or self.generation(theft["key"], float(theft["start"]))

    def kill(self, key: str, hour: float, *, prepared: bool) -> None:
        """The current key stops working. Without preparation its services stand still for a while."""
        generation = self.generation(key, hour)
        self.story["dead"].setdefault(key, []).append([generation, round(hour, 4)])
        if not prepared:
            self.story["outages"].append([key, round(hour, 4), round(hour + REPAIR_HOURS, 4)])

    # -- usage ------------------------------------------------------------------------------------

    def _moves(self, index: int, spec: KeySpec) -> list[dict[str, Any]]:
        """Our own people and services in new places, which looks a little like a theft."""
        rng = random.Random(f"{self.seed}:moves:{spec.key}")
        moves, at, n = [], rng.expovariate(1 / MOVE_EVERY), 0
        while at < HOURS:
            kind = rng.choices(list(MOVES_FROM), list(MOVES_FROM.values()))[0]
            moves.append(make_move(rng, spec, at, kind, f"net-{index}-{n}"))
            at += rng.expovariate(1 / MOVE_EVERY)
            n += 1
        return moves

    def uses(self, hour: int) -> list[Use]:
        """All use of all keys in one hour."""
        rng = np.random.default_rng([self.seed, hour])
        busy = np.random.default_rng([self.seed, 99, hour // 3]).random(len(self.pairs)) < 0.008
        noise = rng.lognormal(0.0, 0.12, len(self.pairs)) * np.where(busy, 2.6, 1.0)
        calls = np.round(self.base * self.shapes[:, hour % 168] * noise).astype(np.int64)
        probes = rng.binomial(calls, 0.008)
        denied = rng.binomial(calls, 0.003)
        out: list[Use] = []
        for i, (spec, _) in enumerate(self.pairs):
            if calls[i] <= 0:
                continue
            down = self._outage(spec.key, hour)
            count = int(calls[i])
            out.append(
                Use(
                    key=spec.key,
                    who=self.services[i],
                    ours=True,
                    calls=count,
                    probes=int(probes[i]),
                    denied=max(int(denied[i]), int(count * down)),
                    mb=round(count * float(self.mb[i]) * (1 - down), 3),
                    outage=down > 0,
                )
            )
        for spec in KEYS:
            for move in (*self.planned[spec.key], *self._extra(spec.key)):
                if move["start"] < hour + 1 and hour < move["end"]:
                    use = self._move_use(spec, move, hour)
                    if use is not None:
                        out.append(use)
        for theft in self.story["thefts"]:
            if theft["start"] < hour + 1 and hour < theft["end"]:
                out.extend(self._theft_use(theft, hour))
        return out

    def _outage(self, key: str, hour: int) -> float:
        """Share of the hour in which the services of a key were refused."""
        return max(
            (
                max(0.0, min(end, hour + 1) - max(start, hour))
                for name, start, end in self.story["outages"]
                if name == key
            ),
            default=0.0,
        )

    def _extra(self, key: str) -> Iterable[dict[str, Any]]:
        return (m for m in self.story["moves"] if m["key"] == key)

    def _move_use(self, spec: KeySpec, move: dict[str, Any], hour: int) -> Use | None:
        rng = random.Random(f"{self.seed}:{move['who']['key']}:{hour}")
        office = co.DAY_SHAPE["office"][hour % 24] * (0.3 if is_weekend(hour) else 1.0)
        level = 1.0 if move["who"]["network_kind"] == "cloud" else office
        calls = round(move["calls"] * level * rng.lognormvariate(0, 0.4))
        if calls <= 0:
            return None
        refused = move["refused"] if hour < move["clumsy_until"] else 0.004
        return Use(
            key=spec.key,
            who=Who(**move["who"]),
            ours=False,
            calls=calls,
            probes=_binomial(rng, calls, move["looks"]),
            denied=_binomial(rng, calls, refused),
            mb=round(calls * spec.mb_per_call * rng.uniform(0.5, 1.5), 3),
            start=max(0.0, move["start"] - hour),
        )

    def _theft_use(self, theft: dict[str, Any], hour: int) -> list[Use]:
        spec, who = KEY_BY_NAME[theft["key"]], Who(**theft["who"])
        rng = random.Random(f"{self.seed}:{who.key}:{hour}")
        age = max(0.0, hour - theft["start"])
        if theft["style"] == "quiet":
            if age >= 3 and rng.random() < 0.45:  # looks around first, then comes and goes
                return []
            calls, looks, refused, share = rng.randint(6, 34), 0.22, 0.10, 0.4
        elif theft["style"] == "bot":
            calls = rng.randint(120, 700)
            looks, refused, share = (0.55, 0.30, 0.1) if age < 1 else (0.10, 0.06, 3.0)
        else:
            calls = rng.randint(60, 420)
            looks, refused, share = (0.40, 0.18, 0.5) if age < 2 else (0.07, 0.03, 8.0)
        calls = max(2, round(calls * rng.uniform(0.7, 1.3)))
        usual = spec.calls * spec.mb_per_call
        start = max(0.0, theft["start"] - hour)
        generation = self.stolen(theft)
        died = self.died(theft["key"], generation)
        full = Use(
            key=spec.key,
            who=who,
            ours=False,
            calls=calls,
            probes=_binomial(rng, calls, looks),
            denied=_binomial(rng, calls, refused),
            mb=round(usual * share * rng.uniform(0.5, 1.6) * (1 - start), 3),
            start=start,
            generation=generation,
        )
        if died >= hour + 1:
            return [full]
        dead = Use(
            key=spec.key, who=who, ours=False, calls=max(1, calls // 6), probes=0,
            denied=max(1, calls // 6), mb=0.0, start=max(start, died - hour), dead=True,
        )  # fmt: skip
        if died <= max(hour, theft["start"]):
            tried = hour - max(died, theft["start"])
            return [dead] if tried < GIVES_UP_AFTER else []
        alive = full.upto(died - hour)
        return [alive, dead] if alive is not None and alive.calls else [dead]

    # -- commits ----------------------------------------------------------------------------------

    def commits(self, day: int) -> list[SimCommit]:
        """The work of one day. Keys that people leak are the ones valid at that moment."""
        rng = random.Random(f"{self.seed}:commits:{day}")
        weekend = day % 7 >= 5
        count = _poisson(rng, 8 if weekend else 34)
        hours = co.DAY_SHAPE["office"]
        times = sorted(
            day * 24 + rng.choices(range(24), hours)[0] + rng.random() for _ in range(count)
        )
        leaks = set(
            rng.sample(
                range(count), min(count, _poisson(rng, LEAKS_PER_DAY * (0.3 if weekend else 1.28)))
            )
        )
        return [self._commit(rng, at, leak=i in leaks) for i, at in enumerate(times)]

    def _commit(self, rng: random.Random, at: float, *, leak: bool) -> SimCommit:
        snippets: list[Snippet] = []
        key: str | None = None
        repo = rng.choices(co.REPOS, [r.share * (0.5 if r.is_public else 1) for r in co.REPOS])[0]
        if leak:
            public = rng.random() < IN_PUBLIC
            repos = [r for r in co.REPOS if r.is_public is public]
            if rng.random() < KNOWN_TO_VAULT:
                spec = rng.choice(KEYS)
                fitting = [r for r in repos if r.language in spec.languages]
                repo = rng.choices(fitting or repos, [r.share for r in fitting or repos])[0]
                key, rule = spec.key, spec.rule
                value = key_value(self.seed, spec.key, self.generation(spec.key, at))
            else:
                repo = rng.choices(repos, [r.share for r in repos])[0]
                rule = rng.choice(co.LOOSE_RULES)
                value = corpus.new_secret(random.Random(f"{self.seed}:loose:{at:.6f}"), rule)
            snippets.append(corpus.leak(rng, rule, value, language=repo.language))
        elif rng.random() < LOOKALIKE:
            snippets.append(corpus.lookalike(rng, language=repo.language))
        others = rng.choice((0, 1, 1, 2)) if snippets else rng.choice((1, 1, 2, 3))
        snippets += [corpus.clean(rng, language=repo.language) for _ in range(others)]
        team = repo.team if rng.random() < 0.85 else rng.choice(co.TEAMS)
        return SimCommit(
            at=at,
            repo=repo,
            author=rng.choice(co.PEOPLE[team]),
            message=rng.choice(co.MESSAGES),
            sha=f"{rng.getrandbits(160):040x}",
            snippets=tuple(snippets),
            leaked_key=key,
        )

    def theft_after_leak(self, commit: SimCommit) -> dict[str, Any] | None:
        """Does somebody find the key in this commit, and when?"""
        assert commit.leaked_key is not None
        rng = random.Random(f"{self.seed}:found:{commit.sha}")
        chance, delay = STOLEN[commit.repo.is_public]
        if rng.random() >= chance:
            return None
        style = rng.choice(("bot", "bot", "smash")) if commit.repo.is_public else "quiet"
        return add_theft(
            self.story,
            key=commit.leaked_key,
            generation=self.generation(commit.leaked_key, commit.at),
            start=commit.at + 0.05 + rng.expovariate(1 / delay),
            style=style,
            network=rng.choices(("hosting", "hidden", "home", "cloud"), (45, 25, 15, 15))[0],
            via="leak",
        )


def make_move(rng: random.Random, spec: KeySpec, at: float, kind: str, name: str) -> dict[str, Any]:
    country = rng.choice(co.FAR) if rng.random() < 0.1 else "AE"
    network = {
        "cloud": rng.choice(("Cloud region Dubai B", "Cloud region Bahrain", "Build servers")),
        "office": rng.choice(("Office network", "Branch office Sharjah")),
        "home": "Home internet",
        "hosting": rng.choice(co.HOSTING),
        "hidden": "Shadewind VPN",
    }[kind]
    clumsy = rng.random() < CLUMSY
    by_machine = kind in ("cloud", "hosting")
    return {
        "key": spec.key,
        "start": round(at, 4),
        "end": round(at + 2 + rng.expovariate(1 / (24 * (12 if by_machine else 4))), 4),
        "calls": round(spec.calls * rng.uniform(0.05, 0.4)) if by_machine else rng.randint(4, 60),
        "looks": rng.uniform(0.005, 0.03) if by_machine else rng.uniform(0.02, 0.15),
        "refused": rng.uniform(0.15, 0.5),
        "clumsy_until": round(at + rng.uniform(1.5, 5), 4) if clumsy else 0.0,
        "who": asdict(
            Who(
                key=name,
                name=network,
                kind="unknown",
                network=f"{network}, {country}",
                network_kind=kind,
                country=country,
                agent=rng.choice(
                    ("python-httpx/0.28", "psql 17", "node 24", "Mozilla/5.0", "dbeaver")
                ),
            )
        ),
    }


def planted(commit: SimCommit) -> list[Planted]:
    return [p for s in commit.snippets for p in s.planted]


def _binomial(rng: random.Random, n: int, p: float) -> int:
    if n > 400:  # close enough, and fast
        return min(n, max(0, round(rng.gauss(n * p, math.sqrt(n * p * (1 - p))))))
    return sum(rng.random() < p for _ in range(n))


def _poisson(rng: random.Random, mean: float) -> int:
    limit, product, count = math.exp(-mean), rng.random(), 0
    while product > limit:
        product *= rng.random()
        count += 1
    return count
