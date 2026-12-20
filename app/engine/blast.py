"""What does a key open? Follow the doors it opens, and the keys that lie behind them.

Every door has a probability that a thief gets through. The most likely way to a place is the path
with the largest product, found by Dijkstra's algorithm on -log(p). The expected loss adds up, over
all places, the probability of getting there times what the place is worth."""

import heapq
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

NEGLIGIBLE = 0.01  # ways less likely than this are not followed


@dataclass(frozen=True)
class Door:
    target: str
    probability: float
    how: str  # key of the sentence that explains it


@dataclass(frozen=True)
class Reached:
    key: str
    probability: float
    depth: int
    via: str  # where the thief stood before
    how: str


@dataclass(frozen=True)
class Reach:
    places: tuple[Reached, ...]
    total: float


def reach(
    doors: Sequence[Door], links: Mapping[str, Sequence[Door]], worth: Mapping[str, float]
) -> Reach:
    """Everything that can be reached with a key that has these `doors`. `links`: the doors behind
    every place. `worth`: what the loss of a place costs."""
    best: dict[str, Reached] = {}
    heap: list[tuple[float, int, str, str, str]] = []
    for door in doors:
        heapq.heappush(heap, (-math.log(door.probability), 1, door.target, "", door.how))
    while heap:
        cost, depth, place, via, how = heapq.heappop(heap)
        probability = math.exp(-cost)
        if place in best or probability < NEGLIGIBLE:
            continue
        best[place] = Reached(place, probability, depth, via, how)
        for door in links.get(place, ()):
            if door.target not in best:
                step = cost - math.log(door.probability)
                heapq.heappush(heap, (step, depth + 1, door.target, place, door.how))
    places = tuple(sorted(best.values(), key=lambda r: (r.depth, -r.probability, r.key)))
    return Reach(places, sum(r.probability * worth.get(r.key, 0.0) for r in places))
