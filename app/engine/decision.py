"""Revoke now, switch over first, or wait for a quiet hour?

Every option costs something. Switching a key off at once stops the services that use it until they
have a new one. Every hour that the old key stays alive gives a thief more time: one who is there
already, or one who may still come. Both are money, so they can be added, and the smallest sum wins.

The loss follows 1 - exp(-t / PACE): a thief takes the easy things first.
"""

import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass

PACE_HOURS = 20.0  # after this time a thief has taken 63 % of what can be taken
REPAIR_HOURS = 1.5  # how long a service stands still when its key dies without warning
MISTAKE = 0.02  # chance that a service was overlooked when the keys were switched
HORIZON = 48
KINDS = ("revoke", "rotate", "wait")


@dataclass(frozen=True)
class Option:
    kind: str
    hours: float  # until the old key is dead
    downtime: float
    theft: float
    possible: bool = True

    @property
    def total(self) -> float:
        return self.downtime + self.theft


@dataclass(frozen=True)
class Decision:
    options: tuple[Option, ...]
    best: str
    curve: tuple[tuple[int, float, float], ...]  # hour, downtime if revoked then, loss until then

    def option(self, kind: str) -> Option:
        return next(o for o in self.options if o.kind == kind)


def taken(hours: float) -> float:
    """Share of the reachable value that a thief has after so many hours."""
    return 1 - math.exp(-max(hours, 0.0) / PACE_HOURS)


def expected_loss(hours: float, worth: float, present: float, hazard: float) -> float:
    """Expected loss in the coming `hours`: from a thief who is there with probability `present`,
    and from one who may arrive at the rate `hazard` per hour."""
    t, pace = max(hours, 0.0), 1 / PACE_HOURS
    if abs(hazard - pace) < 1e-9:
        hazard += 1e-7
    later = (
        1
        - math.exp(-hazard * t)
        - hazard * (math.exp(-hazard * t) - math.exp(-pace * t)) / (pace - hazard)
    )
    return worth * (present * taken(t) + (1 - present) * max(later, 0.0))


def switch_hours(services: int) -> float:
    """Making the second key, half an hour per service, and a look at the log before the end."""
    return 0.5 + 0.5 * max(services, 1)


def decide(
    *,
    worth: float,
    present: float,
    hazard: float,
    downtime_at: Callable[[float], float],
    services: int,
    can_overlap: bool,
) -> Decision:
    """`downtime_at(h)`: what it costs when the key dies h hours from now without warning."""
    curve = tuple(
        (h, downtime_at(float(h)), expected_loss(h, worth, present, hazard))
        for h in range(HORIZON + 1)
    )
    quiet = min(curve[1:], key=lambda point: point[1] + point[2])
    length = switch_hours(services)
    options = (
        Option("revoke", 0.0, downtime_at(0.0), 0.0),
        Option(
            "rotate",
            length,
            MISTAKE * downtime_at(length),
            expected_loss(length, worth, present, hazard),
            possible=can_overlap,
        ),
        Option("wait", float(quiet[0]), quiet[1], quiet[2]),
    )
    best = min((o for o in options if o.possible), key=lambda o: (o.total, KINDS.index(o.kind)))
    return Decision(options, best.kind, curve)


def downtime_cost(per_hour: Sequence[float], start_hour: float) -> float:
    """Cost of REPAIR_HOURS without the service, starting at `start_hour` of a week of hourly costs
    (168 values, Monday 00:00 first)."""
    total, at, left = 0.0, start_hour, REPAIR_HOURS
    while left > 1e-9:
        step = min(left, math.floor(at) + 1 - at)
        total += per_hour[math.floor(at) % len(per_hour)] * step
        at += step
        left -= step
    return total
