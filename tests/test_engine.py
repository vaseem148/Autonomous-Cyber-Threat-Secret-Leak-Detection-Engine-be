"""The three engines: evidence against strangers, what a key opens, and which decision is cheapest."""

import math
import random
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.engine.blast import Door, reach
from app.engine.decision import (
    PACE_HOURS,
    REPAIR_HOURS,
    decide,
    downtime_cost,
    expected_loss,
    taken,
)
from app.engine.evidence import (
    FORGET_AFTER_HOURS,
    HOURS_PER_MONTH,
    LEARN_HOURS,
    OURS_FROM,
    OURS_NEW_COUNTRY,
    THIEF_FROM,
    TRUST_AFTER_HOURS,
    Reading,
    Seen,
    alarm_line,
    forget,
    grown_quiet,
    network_evidence,
    new_state,
    read_hour,
    share_evidence,
    stranger_probability,
)

RATE = 1 / 1000  # new users of our own per key and hour
OURS = Seen("checkout", True, "cloud", "AE", calls=400, probes=3, denied=1, mb=2.0)
THIEF = Seen("rented", False, "hosting", "SC", calls=200, probes=90, denied=40, mb=1.0)


def learned(hours: int = LEARN_HOURS + 1) -> dict[str, object]:
    """What the engine knows about a key after a quiet week."""
    state = new_state()
    for _ in range(hours):
        state = read_hour(state, [OURS], new_users_per_hour=RATE).state
    return state


def read(state: dict[str, object], *seen: Seen, hours: int = 1) -> Reading:
    for _ in range(hours):
        reading = read_hour(state, seen, new_users_per_hour=RATE)
        state = reading.state
    return reading


# -- evidence --------------------------------------------------------------------------------------


def test_the_alarm_line_keeps_the_promise_for_all_keys_together() -> None:
    assert alarm_line(36, 1.0) == pytest.approx(math.log10(36 * HOURS_PER_MONTH))
    assert alarm_line(36, 0.1) == pytest.approx(alarm_line(36, 1.0) + 1)  # ten times stricter
    assert alarm_line(0, 1.0) == alarm_line(1, 1.0)


@pytest.mark.parametrize("kind", list(OURS_FROM))
@pytest.mark.parametrize("new_country", [True, False])
def test_where_somebody_comes_from_is_a_likelihood_ratio(kind: str, new_country: bool) -> None:
    """Averaged over our own new users, the odds of the first hour are at most one."""
    odds = 10 ** network_evidence(kind, new_country, RATE)
    assert odds > 0 and 10 ** network_evidence(kind, new_country, RATE / 10) > odds
    expected = sum(
        RATE
        * share
        * (OURS_NEW_COUNTRY if far else 1 - OURS_NEW_COUNTRY)
        * 10 ** network_evidence(name, far, RATE)
        for name, share in OURS_FROM.items()
        for far in (True, False)
    )
    assert expected == pytest.approx(0.9) and sum(THIEF_FROM.values()) == pytest.approx(1)


def test_honest_behaviour_wins_no_bet_on_average() -> None:
    """The promise needs an expected value of one for users whose habits follow the first story."""
    rng = random.Random(7)
    usual, total, rounds = 0.02, 0.0, 20_000
    for _ in range(rounds):
        share = rng.betavariate(usual * 10, (1 - usual) * 10)
        calls = 40
        hits = sum(rng.random() < share for _ in range(calls))
        total += 10 ** share_evidence(hits, calls, usual)
    assert total / rounds < 1.15


@given(calls=st.integers(1, 5000), more=st.integers(0, 5000), usual=st.floats(0.004, 0.4))
def test_more_refusals_do_not_clear_a_user(calls: int, more: int, usual: float) -> None:
    few, many = sorted((min(more, calls), calls // 2 + min(more, calls) // 2))
    if many / calls > usual:
        # Both stories average over many habits, so a fraction of a digit can go the other way.
        assert share_evidence(many, calls, usual) >= share_evidence(few, calls, usual) - 0.15
    assert share_evidence(0, calls, usual) >= math.log10(0.5) - 1e-9  # calm proves little


def test_a_thief_crosses_the_line_and_a_colleague_in_a_new_place_does_not() -> None:
    line, state = alarm_line(36, 1.0), learned()
    thief = read(state, OURS, THIEF)
    assert thief.actor == "rented" and thief.log_odds > line
    assert thief.evidence.network > 0 and thief.evidence.probing > 0 and thief.evidence.refused > 0
    at_home = Seen("home", False, "home", "AE", calls=60, probes=1, denied=0, mb=0.2)
    colleague = read(state, OURS, at_home, hours=24)
    assert 0 < colleague.log_odds < line


def test_a_service_with_a_wrong_setting_collects_no_evidence_by_repeating_itself() -> None:
    """It fails in the same way every hour. Hour by hour that must not add up to an alarm."""
    clumsy = Seen("new-job", False, "cloud", "AE", calls=300, probes=2, denied=60, mb=0.5)
    once = read(learned(), OURS, clumsy)
    week = read(learned(), OURS, clumsy, hours=24 * 6)
    assert week.evidence.refused - once.evidence.refused < 1.0
    assert week.log_odds < alarm_line(36, 1.0)


def test_the_running_hour_can_be_read_again_and_again() -> None:
    state = learned()
    before = repr(state)
    first = read_hour(state, [OURS, THIEF], new_users_per_hour=RATE, part=0.4)
    again = read_hour(state, [OURS, THIEF], new_users_per_hour=RATE, part=0.4)
    assert first == again and repr(state) == before


def test_in_the_first_week_everybody_is_taken_for_one_of_ours() -> None:
    reading = read(new_state(), OURS, THIEF)
    assert reading.trusted == ["rented"] and reading.log_odds == 0


def test_users_that_left_are_forgotten_and_calm_ones_become_ours() -> None:
    home = Seen("home", False, "home", "AE", calls=60, probes=0, denied=0, mb=0.2)
    state = read(learned(), OURS, home).state
    assert "home" in read(state, OURS, hours=FORGET_AFTER_HOURS - 1).state["watched"]
    assert read(state, OURS, hours=FORGET_AFTER_HOURS).state["watched"] == {}

    line = alarm_line(36, 1.0)
    almost = read(learned(), OURS, home, hours=TRUST_AFTER_HOURS - 1).state
    assert grown_quiet(almost, line) == []
    calm = read(almost, OURS, home).state
    assert grown_quiet(calm, line) == ["home"]
    assert forget(calm, ["home"])["watched"] == {}
    loud = read(learned(), OURS, THIEF, hours=TRUST_AFTER_HOURS).state
    assert grown_quiet(loud, line) == []


def test_probability_grows_with_evidence_and_with_time_in_public() -> None:
    assert stranger_probability(None, 0.0008, 1) < stranger_probability(None, 0.12, 1)
    assert stranger_probability(None, 0.12, 1) < stranger_probability(None, 0.12, 48) < 0.11
    weak, strong = (stranger_probability(e, 0.0008, 5) for e in (1.0, 6.0))
    assert weak < 0.02 and strong > 0.99
    assert 0 <= stranger_probability(300.0, 0.12, 1e6) <= 1


# -- what a key opens ------------------------------------------------------------------------------


def test_reach_takes_the_most_likely_way_and_counts_every_place_once() -> None:
    links = {
        "server": [Door("database", 0.5, "password"), Door("backup", 0.9, "script")],
        "backup": [Door("database", 0.8, "copy"), Door("server", 1.0, "back")],  # a circle
        "dead end": [Door("nothing", 0.001, "unlikely")],
    }
    found = reach(
        [Door("server", 1.0, "key"), Door("dead end", 0.5, "key")],
        links,
        {"database": 1000.0, "server": 100.0, "nothing": 1e9},
    )
    places = {p.key: p for p in found.places}
    assert places["database"].via == "backup" and places["database"].depth == 3
    assert places["database"].probability == pytest.approx(0.72)
    assert "nothing" not in places
    assert found.total == pytest.approx(0.72 * 1000 + 100)


# -- which decision is cheapest --------------------------------------------------------------------


def brute_loss(hours: float, worth: float, present: float, hazard: float) -> float:
    """The same expectation by adding up small steps of time."""
    steps = 4000
    later = sum(
        hazard * math.exp(-hazard * at) * taken(hours - at) * hours / steps
        for at in ((i + 0.5) * hours / steps for i in range(steps))
    )
    return worth * (present * taken(hours) + (1 - present) * later)


@given(
    hours=st.floats(0.1, 100),
    present=st.floats(0, 1),
    hazard=st.one_of(st.just(1 / PACE_HOURS), st.floats(1e-6, 0.5)),
)
def test_the_expected_loss_is_the_integral_over_all_arrivals(
    hours: float, present: float, hazard: float
) -> None:
    exact = expected_loss(hours, 1000.0, present, hazard)
    assert exact == pytest.approx(brute_loss(hours, 1000.0, present, hazard), rel=2e-3, abs=0.05)
    assert 0 <= exact <= 1000 and expected_loss(hours + 1, 1000.0, present, hazard) >= exact


def choice(present: float, *, worth: float = 500_000, overlap: bool = True, quiet: int = 9) -> str:
    """Busy now (AED 20,000 for a surprise), nearly free `quiet` hours later."""
    return decide(
        worth=worth,
        present=present,
        hazard=0.000003,
        downtime_at=lambda h: 500.0 if h >= quiet else 20_000.0,
        services=2,
        can_overlap=overlap,
    ).best


def test_a_thief_means_now_and_a_quiet_key_waits_for_a_better_moment() -> None:
    assert choice(0.99) == "revoke"
    assert choice(0.02) == "rotate"
    assert choice(0.0001, overlap=False) == "wait"
    assert choice(0.3, overlap=False) == "revoke"


@given(
    present=st.floats(0, 1),
    worth=st.floats(0, 5e6),
    downtime=st.floats(0, 1e5),
    overlap=st.booleans(),
)
def test_the_best_option_is_possible_and_never_dearer_than_another(
    present: float, worth: float, downtime: float, overlap: bool
) -> None:
    decision = decide(
        worth=worth,
        present=present,
        hazard=0.0008,
        downtime_at=lambda h: downtime * (1 + math.cos(h / 4)) / 2,
        services=1,
        can_overlap=overlap,
    )
    best = decision.option(decision.best)
    assert best.possible and (overlap or best.kind != "rotate")
    assert all(best.total <= o.total for o in decision.options if o.possible)
    assert len(decision.curve) == 49 and decision.curve[0][2] == 0


def test_downtime_costs_what_the_hours_cost() -> None:
    week = [0.0] * 168
    week[10], week[11] = 100.0, 200.0
    assert REPAIR_HOURS == 1.5
    assert downtime_cost(week, 10.0) == pytest.approx(100 + 100)
    assert downtime_cost(week, 10.5) == pytest.approx(50 + 200)
    assert downtime_cost(week, 167.75) == 0  # over the end of the week
    start = datetime(2026, 6, 1, tzinfo=UTC)
    assert (start + timedelta(hours=REPAIR_HOURS)).hour == 1
