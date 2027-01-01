"""
©AngelaMos | 2026
test_correlation.py

Tests for evaluating one rule against a series of events

Replay hands events to evaluate_rule at chosen moments. A rule goes by
the time an event carries, so a test covers a whole cooldown without
waiting for it. test_engine.py covers the stream and the engine loop.

Where chance decides what arrives when, the expected result comes from a
simpler way to get it: the same events in order, or the definition of the
rule applied to every window.

Tests:
  Thresholds - windows, groups, late and repeated events, cooldown
  Sequences - the order events happened in, however they arrive
  Aggregations - different values count, repeated ones do not
  Definitions - every rule type reports the latest window that meets its own
  Filters - numbers and flags by value, an empty value matches nothing
  Late events - complete an old window, by any source, also with a pause
  Repeated alerts - none within the cooldown, whatever arrives late
  Attacks - reported once, however many there were and however long they took
  Memory - what an event costs, whose events go first, how much a rule reads
  Edited rules - count from zero, and stay quiet until the cooldown is over

Connects to:
  correlation.py - evaluate_rule and CorrelationState under test
  conftest.py - rule stores the rule of each test
  compose.yml - the memory of the engine, which a full state has to fit into
"""

import gc
import random
import tracemalloc
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, UTC
from itertools import islice, pairwise, permutations
from pathlib import Path
from typing import Any

import pytest
import yaml
from bson import ObjectId

from app.config import settings
from app.engine import correlation
from app.engine.correlation import (
    CorrelationState,
    EvaluationResult,
    KeptEvent,
    evaluate_rule,
)
from app.models.CorrelationRule import CorrelationRule
from app.schemas.rule import MAX_STEPS


START = datetime(2026, 1, 1, tzinfo = UTC)


class Replay:
    """
    Feeds events to one rule at chosen moments
    """
    def __init__(self, rule: CorrelationRule) -> None:
        self.rule = rule
        self.state = CorrelationState()
        self.sent = 0

    def send(
        self,
        second: float,
        event_type: str = "login_failure",
        event_id: str | None = None,
        **fields: Any,
    ) -> EvaluationResult | None:
        self.sent += 1
        result = evaluate_rule(
            self.rule,
            event_id or f"event-{self.sent}",
            START + timedelta(seconds = second),
            {
                "event_type": event_type,
                "source_ip": "198.51.100.7",
                **fields
            },
            self.state,
        )
        if result is not None:
            self.state.mark_fired(result)
        return result


def test_a_threshold_fires_on_the_event_that_reaches_it(rule) -> None:
    replay = Replay(rule(threshold = 3))
    assert replay.send(0) is None
    assert replay.send(1) is None

    fired = replay.send(2)
    assert fired is not None
    assert fired.group_value == "198.51.100.7"
    assert fired.matched_event_ids == ["event-1", "event-2", "event-3"]


def test_events_outside_the_window_do_not_count(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    assert [replay.send(second) for second in (0, 50, 100, 150)] == [None] * 4


def test_groups_are_counted_separately(rule) -> None:
    replay = Replay(rule(threshold = 2))
    assert replay.send(0, source_ip = "203.0.113.1") is None
    assert replay.send(1, source_ip = "203.0.113.2") is None
    assert replay.send(2, source_ip = "203.0.113.1") is not None


def test_late_events_still_count(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    assert replay.send(0) is None
    assert replay.send(40) is None
    assert replay.send(20) is not None


def test_a_late_event_does_not_stretch_the_window(rule) -> None:
    replay = Replay(rule(threshold = 2, window_seconds = 60))
    assert [replay.send(second) for second in (100, 10)] == [None] * 2


def test_an_event_delivered_twice_counts_once(rule) -> None:
    replay = Replay(rule(threshold = 2))
    assert replay.send(0, event_id = "same") is None
    assert replay.send(0, event_id = "same") is None


def test_a_rule_stays_quiet_during_its_cooldown(rule) -> None:
    replay = Replay(rule(threshold = 1))
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    assert replay.send(0) is not None
    assert replay.send(cooldown - 1) is None
    assert replay.send(cooldown) is not None


def test_the_events_of_a_cooldown_do_not_count_once_it_is_over(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    fired = [second for second in range(600) if replay.send(second) is not None]
    assert fired == [9, 9 + settings.CORRELATION_COOLDOWN_SECONDS + 9]


def brute_force_then_login(rule) -> CorrelationRule:
    return rule(
        "sequence",
        steps = [
            {
                "event_filter": {
                    "event_type": "login_failure"
                },
                "count": 2
            },
            {
                "event_filter": {
                    "event_type": "login_success"
                },
                "count": 1
            },
        ],
    )


any_arrival = pytest.mark.parametrize("arrival", list(permutations(range(3))))


@any_arrival
def test_a_sequence_fires_once_its_steps_happened_in_order(
    arrival: tuple[int,
                   ...],
    rule,
) -> None:
    replay = Replay(brute_force_then_login(rule))
    happened = ["login_failure", "login_failure", "login_success"]
    *early, last = [replay.send(second, happened[second]) for second in arrival]
    assert early == [None, None]
    assert last is not None
    assert len(last.matched_event_ids) == 3


@any_arrival
def test_a_login_followed_by_typos_is_not_a_break_in(
    arrival: tuple[int,
                   ...],
    rule,
) -> None:
    replay = Replay(brute_force_then_login(rule))
    happened = ["login_success", "login_failure", "login_failure"]
    assert [replay.send(second, happened[second]) for second in arrival] == [None] * 3


def test_a_reported_sequence_is_not_repeated_by_its_first_step(rule) -> None:
    replay = Replay(brute_force_then_login(rule))
    replay.rule.conditions = replay.rule.conditions | {"window_seconds": 3600}
    replay.send(0)
    replay.send(1)
    assert replay.send(2, "login_success") is not None

    later = 2 + settings.CORRELATION_COOLDOWN_SECONDS
    assert replay.send(later) is None
    assert replay.send(later + 1, "login_success") is not None


def test_a_late_event_does_not_report_a_sequence_that_was_over_before_it(rule) -> None:
    replay = Replay(brute_force_then_login(rule))
    replay.rule.conditions = replay.rule.conditions | {"window_seconds": 3600}
    for second, event_type in enumerate(["login_failure"] * 2 + ["login_success"]):
        reported = replay.send(second, event_type)
    assert reported is not None

    later = 2 * settings.CORRELATION_COOLDOWN_SECONDS
    assert replay.send(later) is None
    assert replay.send(later - 1) is None, "a little late"
    assert replay.send(later + 9) is None

    second_login = replay.send(later + 5, "login_success")
    assert second_login is not None
    assert "event-7" in second_login.matched_event_ids
    assert "event-3" not in second_login.matched_event_ids


def distinct_queries(rule) -> CorrelationRule:
    return rule(
        "aggregation",
        threshold = 3,
        event_filter = {"event_type": "dns_query"},
        aggregation = "count_distinct",
        aggregation_field = "query",
    )


def test_an_aggregation_counts_different_values_only(rule) -> None:
    replay = Replay(distinct_queries(rule))
    names = ["a.example", "a.example", "b.example", "b.example"]
    assert [replay.send(0, "dns_query", query = name) for name in names] == [None] * 4
    assert replay.send(1, "dns_query") is None, "an event without the field"
    assert replay.send(1, "dns_query", query = "c.example") is not None


def test_a_value_that_left_the_window_no_longer_counts(rule) -> None:
    replay = Replay(distinct_queries(rule))
    window = replay.rule.conditions["window_seconds"]
    for second, name in ((0, "a"), (1, "b"), (window, "b"), (window + 1, "c")):
        assert replay.send(second, "dns_query", query = name) is None


def test_events_of_the_same_second_count_in_the_order_they_arrived(rule) -> None:
    replay = Replay(brute_force_then_login(rule))
    for event_type in ("login_success", "login_failure", "login_failure"):
        assert replay.send(0, event_type) is None
    assert replay.send(0, "login_success") is not None


def meets(conditions: dict[str, Any], window: list[KeptEvent]) -> bool:
    """
    Judge a window by the definition of its rule, however long that takes
    """
    marks = [event.marks for event in window]
    if "steps" not in conditions:
        values = {mark for some in marks for mark in some}
        counted = values if "aggregation" in conditions else marks
        return len(counted) >= conditions["threshold"]

    steps = []
    for number, step in enumerate(conditions["steps"]):
        steps += [number] * step["count"]
    done = {0}
    for some in marks:
        unfinished = [count for count in done if count < len(steps)]
        done |= {count + 1 for count in unfinished if steps[count] in some}
    return len(steps) in done and steps[-1] in marks[-1]


def end_of_latest_window(
    conditions: dict[str,
                     Any],
    events: list[KeptEvent],
    at: float,
) -> float | None:
    """
    Look at every window around a time for the last one that meets the conditions
    """
    seconds = conditions["window_seconds"]
    found = None
    for end in [event.timestamp for event in events]:
        window = [event for event in events if 0 <= end - event.timestamp <= seconds]
        if 0 <= end - at <= seconds and meets(conditions, window):
            found = end
    return found


def made_up_conditions(rule_type: str, chance: random.Random) -> dict[str, Any]:
    """
    Return conditions under which one event can stand for several steps
    """
    conditions: dict[str, Any] = {"window_seconds": 300, "group_by": "source_ip"}
    if rule_type != "sequence":
        conditions |= {"event_filter": {}, "threshold": chance.randint(2, 4)}
        if rule_type == "aggregation":
            conditions |= {"aggregation": "count_distinct", "aggregation_field": "name"}
        return conditions

    filters = [{"event_type": "a"}, {"event_type": "b"}, {"name": "x"}]
    counts = chance.choices([1, 2, 3], k = chance.choice([2, 3]))
    steps = [{"event_filter": chance.choice(filters), "count": n} for n in counts]
    return conditions | {"steps": steps}


@pytest.mark.parametrize("rule_type", ["threshold", "aggregation", "sequence"])
def test_a_rule_reports_the_latest_window_that_meets_its_definition(
    rule_type: str,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_COOLDOWN_SECONDS", 0)
    chance = random.Random(7)  # noqa: S311
    judged = rule(rule_type)
    reported = 0
    for _ in range(300):
        judged.conditions = made_up_conditions(rule_type, chance)
        state = CorrelationState()
        for second in chance.sample(range(900), 20):
            at = START + timedelta(seconds = second)
            event = {"event_type": chance.choice("ab"), "name": chance.choice("vwxyz")}
            one_group = event | {"source_ip": "one"}
            result = evaluate_rule(judged, str(second), at, one_group, state)

            kept = [event for group in state._groups.values() for event in group.events]
            is_kept = str(second) in [event.event_id for event in kept]
            expected = end_of_latest_window(judged.conditions, kept, at.timestamp())
            assert (result and result.fired_at) == (expected if is_kept else None)
            reported += result is not None
    assert reported > 300


def test_a_filter_compares_numbers_and_flags_by_value(rule) -> None:
    replay = Replay(
        rule(threshold = 1,
             event_filter = {
                 "dest_port": "445",
                 "blocked": True
             })
    )
    assert replay.send(0, dest_port = 445, blocked = False) is None
    assert replay.send(1, dest_port = 445, blocked = True) is not None


def test_a_filter_without_a_value_matches_nothing(rule) -> None:
    replay = Replay(rule(threshold = 1, event_filter = {"username": ""}))
    assert replay.send(0) is None
    assert replay.send(1, username = "") is None


def test_a_late_event_completes_what_others_began_long_ago(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    replay.send(0)
    replay.send(20)
    for day in range(1, 8):
        assert replay.send(day * 86_400, source_ip = f"203.0.113.{day}") is None
    assert replay.send(40) is not None


def test_a_source_that_was_offline_is_judged_on_its_own(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    assert replay.send(1000) is None, "another source, on time"
    assert replay.send(0) is None
    assert replay.send(1010) is None, "on time"
    assert replay.send(10) is None, "two old ones and two new ones are not three"

    old = replay.send(20)
    assert old is not None
    assert old.matched_event_ids == ["event-2", "event-4", "event-5"]

    new = replay.send(1020)
    assert new is not None
    assert new.matched_event_ids == ["event-1", "event-3", "event-6"]


@pytest.mark.parametrize("begin", [-400, -354, -330, -310, -301, -290, -100])
def test_a_late_attack_is_found_however_old_it_is(begin: int, rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    assert replay.send(0) is None, "another source, on time"
    late = [replay.send(begin + 6 * number) for number in range(10)]
    assert late.count(None) == 9


def test_live_events_do_not_tear_a_late_attack_apart(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    replay.send(0)
    in_between = {1: 5, 3: -20, 5: 10, 7: -10}
    for number in range(9):
        assert replay.send(-330 + 6 * number) is None
        if number in in_between:
            live = f"live-{number}"
            assert replay.send(in_between[number], event_id = live) is None

    found = replay.send(-276)
    assert found is not None
    assert not any(event.startswith("live") for event in found.matched_event_ids)


@pytest.mark.parametrize("live", [320, 381, 500])
def test_a_pause_does_not_tear_a_late_attack_apart(live: int, rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    replay.send(live, event_id = "live")
    seconds = [10 * number for number in range(9)] + [240]
    *early, last = [replay.send(second, event_id = str(second)) for second in seconds]
    assert early == [None] * 9
    assert last is not None
    assert last.matched_event_ids[: 10] == [str(second) for second in seconds]


def test_a_late_break_in_is_found_however_long_the_login_took(rule) -> None:
    replay = Replay(brute_force_then_login(rule))
    assert replay.send(500) is None, "another source, on time"
    assert [replay.send(second) for second in (0, 5)] == [None, None]
    break_in = replay.send(260, "login_success")
    assert break_in is not None
    assert break_in.matched_event_ids == ["event-2", "event-3", "event-4"]


def test_a_live_source_does_not_take_a_late_one_along(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    assert replay.send(0) is None
    first_half = [replay.send(second) for second in range(-305, -300)]
    for second in range(0, 1_000, 100):
        assert replay.send(second - 10) is None, "a little late"
        assert replay.send(second + 100) is None
    [group] = replay.state._groups.values()
    assert len(group.fronts) == 2

    second_half = [replay.send(second) for second in range(-300, -295)]
    assert first_half == [None] * 5
    assert [bool(result) for result in second_half] == [False] * 4 + [True]


@pytest.mark.parametrize("behind", [90, 1_000])
def test_a_busy_source_does_not_crowd_out_a_late_one(
    behind: int,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation, "MAX_WINDOW_EVENTS", 20)
    replay = Replay(distinct_queries(rule))
    replay.rule.conditions = replay.rule.conditions | {"window_seconds": 60}
    now = 0

    def be_busy(until: int) -> None:
        nonlocal now
        while now < until:
            assert replay.send(now, "dns_query", query = "live") is None
            now += 1

    be_busy(200)
    late = []
    for number, name in enumerate("abc"):
        late.append(replay.send(200 - behind + number, "dns_query", query = name))
        be_busy(210 + 10 * number)
    assert [bool(result) for result in late] == [False, False, True]


@pytest.mark.parametrize("is_mixed", [True, False], ids = ["together", "in turn"])
def test_sources_that_catch_up_do_not_get_in_the_way_of_each_other(
    is_mixed: bool,
    rule,
) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    replay.send(0)
    hours = random.Random(7).sample(range(-30, 0), 30)  # noqa: S311
    reports = [(hour, second) for hour in hours for second in (0, 10, 20)]
    if is_mixed:
        reports.sort(key = lambda report: report[1])

    fired = {
        hour
        for hour, second in reports
        if replay.send(hour * 3600 + second) is not None
    }
    assert fired == set(hours)


def test_one_attack_that_two_sources_saw_raises_one_alert(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    on_time = [replay.send(second) for second in (160, 170, 180)]
    assert [bool(result) for result in on_time] == [False, False, True]

    a_little_late = [replay.send(second) for second in range(0, 90, 10)]
    assert a_little_late == [None] * 9


def test_an_attack_long_before_an_alert_raises_its_own(rule) -> None:
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    replay = Replay(rule(threshold = 3, window_seconds = 2 * cooldown))
    assert [bool(replay.send(second)) for second in (0, 1, 2)] == [False, False, True]

    earlier = [replay.send(second - 1.2 * cooldown) for second in (0, 1, 2)]
    assert earlier[: 2] == [None, None]
    assert earlier[2] is not None
    assert earlier[2].matched_event_ids == ["event-4", "event-5", "event-6"]


def test_reports_about_an_alert_stay_quiet_also_after_the_next_one(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    for attack in (0, 1000):
        assert replay.send(attack) is None
        assert replay.send(attack + 1) is None
        assert replay.send(attack + 2) is not None
    assert [replay.send(second) for second in (3, 4, 5, 6)] == [None] * 4


@pytest.mark.parametrize("longest_pause", [0, 280], ids = ["steady", "with a pause"])
def test_a_source_that_was_offline_gets_every_alert_a_replay_would_raise(
    longest_pause: int,
    rule,
) -> None:
    chance = random.Random(7)  # noqa: S311
    brute_force = rule(threshold = 10, window_seconds = 300)
    attacks = 0
    for _ in range(400):
        offline = chance.uniform(600, 7200)
        apart = chance.uniform(1, 30)
        pause = chance.uniform(0, longest_pause)
        first = chance.uniform(-offline, -14 * apart - pause)
        attack = [first + number * apart for number in range(chance.randint(10, 14))]
        half = chance.randrange(len(attack))
        attack[half :] = [second + pause for second in attack[half :]]
        arrivals = [chance.uniform(-offline, 0), *attack]

        engine, in_order = Replay(brute_force), Replay(brute_force)
        found = [engine.send(second) for second in arrivals]
        expected = [in_order.send(second) for second in sorted(arrivals)]
        assert any(found) == any(expected)
        attacks += any(expected)
    assert attacks > 100


def test_a_late_source_repeats_no_alert_of_an_attack_that_lasted_all_day(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    all_day = range(0, 86_400, 30)
    assert len([second for second in all_day if replay.send(second)]) > 150
    assert not any(replay.send(second + 10) for second in all_day)
    [group] = replay.state._groups.values()
    assert len(group.attacks) == 1


def test_a_late_attack_before_a_day_of_alerts_raises_one_alert(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    for second in range(0, 86_400, 30):
        replay.send(second)
    earlier = [replay.send(second - 1_200) for second in range(200)]
    assert len([result for result in earlier if result is not None]) == 1


def test_an_attack_between_two_others_raises_its_own_alert(rule) -> None:
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    replay = Replay(rule(threshold = 1))
    assert replay.send(0) is not None
    assert replay.send(2 * cooldown) is not None
    assert replay.send(cooldown - 1) is None
    assert replay.send(cooldown + 1) is None
    assert replay.send(cooldown) is not None


@pytest.mark.parametrize("step", [1, -1], ids = ["in order", "newest first"])
def test_a_late_source_repeats_no_alert_of_an_attack_that_took_its_time(
    step: int,
    rule,
) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 600))
    check_ins = range(0, 3 * 86_400, 290)
    alerts = [second for second in check_ins if replay.send(second)]
    assert len(alerts) > 200

    reported_before = [second for second in check_ins if second < alerts[-1]]
    assert not any(replay.send(second + 7) for second in reported_before[:: step])


def test_a_group_only_reports_again_what_it_had_to_forget(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation, "REMEMBERED_ATTACKS", 5)
    replay = Replay(rule(threshold = 1))
    attacks = range(0, 20 * 3_600, 3_600)
    assert all(replay.send(attack) for attack in attacks)

    before_all_of_them = [replay.send(second - 7_200) for second in range(10)]
    assert [bool(result) for result in before_all_of_them] == [True] + [False] * 9
    repeated = [attack for attack in attacks if replay.send(attack + 60)]
    assert repeated == [*attacks][:-5]


def test_a_late_event_before_a_long_attack_repeats_none_of_its_alerts(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 600))
    live = [bool(replay.send(second)) for second in (900, 950, 1_000, 1_300)]
    assert live == [False, False, True, True]
    assert replay.send(650) is None


def test_an_attack_that_goes_on_is_reported_once_however_much_else_happens(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 10)
    replay = Replay(rule(threshold = 1))
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    reported = []
    for second in range(cooldown + 1):
        if replay.send(second) is not None:
            reported.append(second)
        for other in range(3):
            assert replay.send(second, source_ip = f"{second} {other}") is not None
    assert reported == [0, cooldown]


def test_a_late_event_does_not_repeat_an_alert(rule) -> None:
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    replay = Replay(rule(threshold = 3, window_seconds = 2 * cooldown))
    assert [bool(replay.send(second)) for second in (0, 10, 20)] == [False, False, True]
    assert replay.send(-4 * cooldown) is None, "older than the window"
    assert replay.send(15) is None, "inside the window"


def test_an_alert_that_a_late_event_completed_silences_what_follows(rule) -> None:
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    replay = Replay(rule(threshold = 3, window_seconds = 2 * cooldown))
    newest = 1.5 * cooldown
    assert replay.send(newest - 1) is None
    assert replay.send(newest) is None
    assert replay.send(0) is not None, "late"
    assert replay.send(newest + 1) is None, "the same attack goes on"


def test_a_window_that_ends_shortly_before_an_alert_raises_no_other(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 400))
    assert [bool(replay.send(second)) for second in (500, 0, 250, 340)] == [
        False,
        False,
        False,
        True,
    ]
    assert replay.send(100) is None


def many_failures(rule) -> CorrelationRule:
    return rule(threshold = 8)


def many_names(rule) -> CorrelationRule:
    return rule(
        "aggregation",
        threshold = 6,
        aggregation = "count_distinct",
        aggregation_field = "username",
    )


@pytest.mark.parametrize(
    "rule_type",
    [many_failures,
     many_names,
     brute_force_then_login],
)
def test_two_alerts_are_never_closer_together_than_the_cooldown(
    rule_type: Callable[...,
                        CorrelationRule],
    rule,
) -> None:
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    slow_rule = rule_type(rule)
    slow_rule.conditions = slow_rule.conditions | {"window_seconds": 2 * cooldown}
    chance = random.Random(7)  # noqa: S311

    def arrival(second: int) -> float:
        is_late = chance.random() < 0.5
        return second + is_late * chance.uniform(0, 1.5 * cooldown)

    alerts = 0
    for _ in range(300):
        replay, times = Replay(slow_rule), []
        for second in sorted(chance.sample(range(6 * cooldown), 40), key = arrival):
            fired = replay.send(
                second,
                chance.choice(["login_failure"] * 4 + ["login_success"]),
                str(second),
                username = chance.choice("abcdefghi"),
            )
            if fired is not None:
                times.append(int(fired.matched_event_ids[-1]))
        times.sort()
        assert all(after - before >= cooldown for before, after in pairwise(times))
        alerts += len(times)
    assert alerts > 300


@pytest.mark.parametrize(
    "rule_type",
    [many_failures,
     many_names,
     brute_force_then_login],
)
def test_a_source_up_to_a_window_late_counts_like_one_on_time(
    rule_type: Callable[...,
                        CorrelationRule],
    rule,
) -> None:
    patient_rule = rule_type(rule)
    window = patient_rule.conditions["window_seconds"]
    chance = random.Random(7)  # noqa: S311

    def arrival(event: tuple[Any, ...]) -> float:
        return event[0] + chance.choice([0, 1]) * chance.uniform(0, window)

    attacks = 0
    for _ in range(400):
        kinds = ["login_failure"] * 9 + chance.choice([["login_success"], []])
        events = [
            (second,
             chance.choice(kinds),
             str(second),
             chance.choice("abcdefgh"))
            for second in sorted(chance.sample(range(5 * window), 20))
        ]
        engine, in_order = Replay(patient_rule), Replay(patient_rule)
        found, expected = (
            [replay.send(*event, username = name) for *event, name in arrivals]
            for replay, arrivals in (
                (engine, sorted(events, key = arrival)),
                (in_order, events),
            )
        )
        assert any(found) == any(expected)
        attacks += any(expected)
    assert 100 < attacks < 400


def test_the_engine_forgets_the_groups_that_were_quiet_the_longest(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    with monkeypatch.context() as small:
        small.setattr(settings, "CORRELATION_MAX_EVENTS", 5)
        for group in "abcd":
            assert replay.send(0, source_ip = group) is None
        assert replay.send(1, source_ip = "a") is None, "no longer the quietest"
        assert replay.send(0, source_ip = "e") is None, "one more than there is room for"

    assert replay.send(2, source_ip = "a") is not None
    for group in "bcde":
        assert replay.send(1, source_ip = group) is None
    fired = [group for group in "bcde" if replay.send(2, source_ip = group)]
    assert fired == ["c", "d", "e"], "one group was forgotten"


def test_one_noisy_group_does_not_push_out_the_others(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation, "MAX_WINDOW_EVENTS", 5)
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 7)
    replay = Replay(distinct_queries(rule))
    for name in ("a", "b"):
        assert replay.send(0, "dns_query", query = name, source_ip = "quiet") is None
    for second in range(100):
        assert replay.send(second, "dns_query", query = "same") is None

    noisy = replay.send(100, "dns_query", query = "other")
    assert noisy is None
    assert replay.send(1, "dns_query", query = "c", source_ip = "quiet") is not None


def test_an_old_place_in_time_makes_room_before_another_group_does(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 7)
    replay = Replay(rule(threshold = 4, window_seconds = 60))
    for second in (0, 1, 2, 10_000):
        assert replay.send(second, source_ip = "active") is None
    for second in (0, 1, 2):
        assert replay.send(second, source_ip = "quiet") is None

    for second in (10_001, 10_002):
        assert replay.send(second, source_ip = "active") is None
    assert replay.send(3, source_ip = "quiet") is not None


def test_making_room_never_takes_the_event_it_is_made_for(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation, "MAX_WINDOW_EVENTS", 3)
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 3)
    replay = Replay(rule(threshold = 3, window_seconds = 300))
    for second in (0, 1_000, 990):
        assert replay.send(second) is None
    assert replay.send(980) is not None


def test_a_limit_smaller_than_an_attack_does_not_hide_it(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 1)
    replay = Replay(rule(threshold = 3))
    assert [bool(replay.send(second)) for second in (0, 1, 2)] == [False, False, True]


def test_a_remembered_attack_takes_a_place_like_an_event(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 10)
    replay = Replay(rule(threshold = 1))

    def raises_an_alert(number: int) -> bool:
        return replay.send(0, source_ip = f"{number}") is not None

    assert all(raises_an_alert(number) for number in range(20))
    newest_first = [raises_an_alert(number) for number in range(19, 13, -1)]
    assert newest_first == [False] * 5 + [True], "five events and their five attacks"


def times_in_many_windows(window: int) -> Iterator[float]:
    """
    Yield times that lie in as many windows of each other as anybody can arrange
    """
    lowest = -10_000.0
    while True:
        end = lowest - window - 1
        yield lowest
        while lowest - end > 1:
            yield end
            end += (lowest - end) * 0.499
        lowest = end


def test_an_event_takes_one_place_whatever_time_it_claims(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 300)
    replay = Replay(brute_force_then_login(rule))
    for second in (0, 1):
        assert replay.send(second, source_ip = "slow attack") is None

    window = replay.rule.conditions["window_seconds"]
    for second in islice(times_in_many_windows(window), 290):
        assert replay.send(second, "login_success") is None
    assert replay.send(2, "login_success", source_ip = "slow attack") is not None


def test_made_up_times_do_not_hide_an_attack_from_the_same_address(rule) -> None:
    replay = Replay(rule(threshold = 10, window_seconds = 300))
    for second in range(9):
        assert replay.send(second) is None
    for number in range(1, 500):
        assert replay.send(-1_000 * number) is None
    assert replay.send(10) is not None


def memory_taken_by(work: Callable[[], None]) -> int:
    """
    Return how many bytes are still in use when some work is done
    """
    gc.collect()
    tracemalloc.start()
    work()
    gc.collect()
    size, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return size


@pytest.mark.parametrize("text", ["x" * 1_000, "\U0001f600" * 1_000])
def test_an_event_costs_the_same_however_long_its_texts_are(text: str, rule) -> None:
    replay = Replay(distinct_queries(rule))

    def send(suffix: str) -> None:
        for number in range(500):
            name = f"{number}{suffix}"
            replay.send(0, "dns_query", query = name, source_ip = name, message = text)

    long = memory_taken_by(lambda: send(text))
    assert long < 1.2 * memory_taken_by(lambda: send(""))


def test_loading_a_rule_again_and_again_does_not_fill_the_memory(rule) -> None:
    replay = Replay(rule(threshold = 10))

    def send(is_loaded_again: bool) -> None:
        for number in range(500):
            if is_loaded_again:
                replay.rule = CorrelationRule.objects.get(id = replay.rule.id)
            replay.send(0, source_ip = f"{is_loaded_again} {number}")

    loaded_again = memory_taken_by(lambda: send(True))
    assert loaded_again < 1.2 * memory_taken_by(lambda: send(False))


def test_a_forgotten_group_leaves_nothing_behind(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 10)
    replay = Replay(rule(threshold = 2))

    def send(groups: int) -> None:
        for number in range(groups):
            replay.send(0, source_ip = f"{groups} {number}")

    many = memory_taken_by(lambda: send(2_000))
    assert many < 2 * memory_taken_by(lambda: send(100))


@pytest.mark.parametrize(
    ("threshold",
     "later"),
    [(5_000,
      5_000),
     (2_000,
      2_000),
     (2_000,
      1)],
    ids = ["too few events",
           "enough events",
           "edited"],
)
def test_a_group_that_was_busy_once_gives_its_memory_back(
    threshold: int,
    later: int,
    rule,
) -> None:
    replay = Replay(distinct_queries(rule))
    window = replay.rule.conditions["window_seconds"]
    replay.rule.conditions = replay.rule.conditions | {"threshold": threshold}

    def calm_down() -> None:
        for number in range(3_000):
            name = f"{number % 1_500}.example"
            assert replay.send(number / 10, "dns_query", query = name) is None
        replay.rule.conditions = replay.rule.conditions | {"threshold": later}
        for step in range(1, 6):
            replay.send(300 + step * (window - 1), "dns_query", query = "a.example")

    assert memory_taken_by(calm_down) < 10_000


def test_the_values_of_events_that_are_gone_take_no_memory(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queries = distinct_queries(rule)
    window = queries.conditions["window_seconds"]

    def memory_after(name: str) -> int:
        replay = Replay(queries)

        def calm_down() -> None:
            for number in range(3_000):
                second, query = -number * (window + 1), name.format(number)
                assert replay.send(second, "dns_query", query = query) is None
            with monkeypatch.context() as crowded:
                crowded.setattr(settings, "CORRELATION_MAX_EVENTS", 10)
                for second in range(9):
                    assert replay.send(second, "dns_query", query = "a.example") is None

        return memory_taken_by(calm_down)

    assert memory_after("{}.example") < 1.2 * memory_after("a.example")


def test_a_group_has_no_tally_once_half_of_its_events_are_gone(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replay = Replay(distinct_queries(rule))
    for second in (0, 1, 10_000, 10_001):
        assert replay.send(second, "dns_query", query = "a.example") is None
    [group] = replay.state._groups.values()
    assert group.tally is not None

    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 3)
    assert replay.send(0, "dns_query", source_ip = "another") is None
    assert len(group.events) == 2
    assert group.tally is None


def test_a_rule_that_was_deleted_leaves_nothing_behind(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 10)
    replay = Replay(rule())
    conditions = replay.rule.conditions

    def use(rules: int) -> None:
        for number in range(rules):
            message = f"{number}".zfill(1_000)
            replay.rule = CorrelationRule(
                id = ObjectId(),
                rule_type = "threshold",
                conditions = conditions | {"event_filter": {
                    "message": message
                }},
            )
            assert replay.send(0, message = message) is None

    use(20)
    many = memory_taken_by(lambda: use(200))
    assert many < 1.5 * memory_taken_by(lambda: use(20))


def test_editing_a_rule_does_not_make_room_for_more_than_there_is(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 50)
    replay = Replay(rule())
    window = replay.rule.conditions["window_seconds"]
    for number in range(400):
        if number % 40 == 0:
            edit = {"threshold": 10 + number}
            replay.rule.conditions = replay.rule.conditions | edit
        assert replay.send(-number * (window + 1)) is None
    [group] = replay.state._groups.values()
    assert len(group.fronts) == 50


def every_event(rule) -> CorrelationRule:
    return rule(threshold = 1)


def longest_sequence(rule) -> CorrelationRule:
    return rule("sequence", steps = [{"event_filter": {}, "count": 2}] * MAX_STEPS)


@pytest.mark.parametrize(
    "rule_type",
    [
        every_event,
        many_failures,
        many_names,
        brute_force_then_login,
        longest_sequence,
    ],
)
def test_a_full_state_leaves_the_engine_most_of_its_memory(
    rule_type: Callable[...,
                        CorrelationRule],
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = Path(__file__).parents[2] / "compose.yml"
    if not compose.exists():
        pytest.skip("only the backend is mounted here")
    engine = yaml.safe_load(compose.read_text())["services"]["engine"]
    megabytes = engine["deploy"]["resources"]["limits"]["memory"].removesuffix("M")

    scale = 128
    places = settings.CORRELATION_MAX_EVENTS // scale
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", places)
    replay = Replay(rule_type(rule))

    def turn_over_twice() -> None:
        for number in range(3 * places):
            name = f"{number:024x}"
            replay.send(number, event_id = name, source_ip = name, username = name)

    assert scale * memory_taken_by(turn_over_twice) < 0.4 * int(megabytes) * 2**20


def test_an_alert_counts_all_events_and_names_the_newest(rule) -> None:
    replay = Replay(rule(threshold = 150))
    *early, fired = [replay.send(second) for second in range(150)]
    assert early == [None] * 149
    assert fired.matched_event_count == 150
    assert fired.matched_event_ids == [f"event-{number}" for number in range(51, 151)]


def test_a_replay_that_forgets_what_is_over_finds_the_same_alerts(rule) -> None:
    chance = random.Random(20)  # noqa: S311
    kinds = ["login_failure", "login_failure", "login_success", "dns_query"]
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    for conditions in (
            rule(threshold = 4,
                 window_seconds = 40),
            rule(threshold = 6,
                 window_seconds = 2 * cooldown),
            distinct_queries(rule),
            brute_force_then_login(rule),
    ):
        keeping, forgetting = Replay(conditions), Replay(conditions)
        remembered = max(conditions.conditions["window_seconds"], cooldown)
        second, alerts, dropped = 0, 0, False
        for _ in range(3_000):
            second += chance.choice([1, 2, 3] * 30 + [1_000])
            kind, group, name = map(chance.choice, (kinds, "abc", "xyz"))
            forgetting.state.forget_before(START.timestamp() + second - remembered)
            expected, found = (
                replay.send(second, kind, source_ip = group, query = name)
                for replay in (keeping, forgetting)
            )
            assert (expected is None) == (found is None)
            if expected is not None:
                assert found.matched_event_ids == expected.matched_event_ids
                alerts += 1
            dropped |= forgetting.state._size < keeping.state._size
        assert alerts > 10
        assert dropped


class Watched(list[Any]):
    """
    A list that counts how many of its items somebody has looked at
    """
    looks = 0

    def __getitem__(self, place: Any) -> Any:
        found = super().__getitem__(place)
        self.looks += len(found) if isinstance(place, slice) else 1
        return found

    def __iter__(self) -> Any:
        self.looks += len(self)
        return super().__iter__()


def out_of_reach(rule) -> CorrelationRule:
    return rule(threshold = 9_999)


ON_TIME, LATE = 100, 1


@pytest.mark.parametrize(
    ("make",
     "earlier",
     "latest",
     "second"),
    [
        (out_of_reach,
         ["login_failure"] * 1_000,
         "login_failure",
         ON_TIME),
        (out_of_reach,
         ["login_failure"] * 1_000,
         "login_failure",
         LATE),
        (distinct_queries,
         ["dns_query"] * 1_000,
         "dns_query",
         ON_TIME),
        (distinct_queries,
         ["dns_query"] * 1_000,
         "dns_query",
         LATE),
        (
            brute_force_then_login,
            ["login_success"] + ["login_failure"] * 999,
            "login_failure",
            ON_TIME,
        ),
        (
            brute_force_then_login,
            ["login_success"] * 1_000,
            "login_success",
            ON_TIME,
        ),
    ],
    ids = [
        "threshold",
        "late threshold",
        "aggregation",
        "late aggregation",
        "first step",
        "last step",
    ],
)
def test_one_more_event_does_not_make_a_rule_read_the_whole_window(
    make: Callable[...,
                   CorrelationRule],
    earlier: list[str],
    latest: str,
    second: int,
    rule,
) -> None:
    replay = Replay(make(rule))
    for number, event_type in enumerate(earlier):
        replay.send(number / 10, event_type, query = "a.example")

    [group] = replay.state._groups.values()
    assert len(group.events) == 1_000
    group.events = Watched(group.events)
    assert replay.send(second, latest, query = "a.example") is None
    assert group.events.looks < 100


@pytest.mark.parametrize("is_edited", [False, True], ids = ["too old", "edited"])
def test_values_that_are_gone_do_not_make_a_rule_read_the_whole_window(
    is_edited: bool,
    rule,
) -> None:
    replay = Replay(distinct_queries(rule))
    for second, name in enumerate(["a", "a", "b"]):
        replay.send(second, "dns_query", query = name, hostname = "one-host")
    if is_edited:
        edit = {"aggregation_field": "hostname"}
        replay.rule.conditions = replay.rule.conditions | edit
    for second in [300, 600, 900, *range(901, 1_100)]:
        replay.send(second, "dns_query", query = "c", hostname = "one-host")

    [group] = replay.state._groups.values()
    group.events = Watched(group.events)
    assert replay.send(1_100, "dns_query", query = "c", hostname = "one-host") is None
    assert group.events.looks < 100 < len(group.events)


def test_values_that_leave_one_by_one_do_not_make_a_rule_read_the_whole_window(
    rule,
) -> None:
    replay = Replay(distinct_queries(rule))
    names = ["a"] * 100 + ["b"] * 400 + ["c"] * 700
    for second, name in enumerate(names):
        assert replay.send(second, "dns_query", query = name) is None

    [group] = replay.state._groups.values()
    group.events = Watched(group.events)
    assert replay.send(len(names), "dns_query", query = "c") is None
    assert group.events.looks < 100 < len(group.events)


def test_a_group_that_calms_down_is_not_counted_again_for_every_event(rule) -> None:
    replay = Replay(distinct_queries(rule))
    busy = [number / 10 for number in range(1_000)]
    calm = [390, *(640 + number / 5 for number in range(300))]
    for second in (*busy, *calm):
        replay.send(second, "dns_query", query = "a.example")

    [group] = replay.state._groups.values()
    group.events = Watched(group.events)
    assert replay.send(700, "dns_query", query = "a.example") is None
    assert group.events.looks < 100 < len(group.events) < 500


def test_an_edited_rule_starts_counting_again(rule) -> None:
    replay = Replay(distinct_queries(rule))
    for name in ("a.example", "b.example"):
        replay.send(0, "dns_query", query = name, hostname = "one-host")

    replay.rule.conditions = replay.rule.conditions | {"aggregation_field": "hostname"}
    assert replay.send(1, "dns_query", query = "c", hostname = "one-host") is None


def test_the_events_an_edited_rule_forgets_make_room_for_others(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_MAX_EVENTS", 4)
    edited, other = Replay(rule(threshold = 5)), Replay(rule(threshold = 3))
    other.state = edited.state
    for replay in (other, edited):
        for second in (0, 1):
            replay.send(second)

    edited.rule.conditions = edited.rule.conditions | {"threshold": 4}
    assert [edited.send(second) for second in (2, 3)] == [None, None]
    assert other.send(2) is not None


def test_an_edited_rule_stays_quiet_until_its_cooldown_is_over(rule) -> None:
    replay = Replay(rule(threshold = 1))
    assert replay.send(0) is not None

    replay.rule.conditions = replay.rule.conditions | {"window_seconds": 60}
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    assert replay.send(cooldown - 1) is None
    assert replay.send(cooldown) is not None
