"""
©AngelaMos | 2026
test_correlation.py

Tests for evaluating one rule against a series of events

Replay hands events to evaluate_rule at chosen moments. A rule goes by
the time an event carries, so a test covers a whole cooldown without
waiting for it. test_engine.py covers the stream and the engine loop.

Tests:
  Thresholds - windows, groups, late and repeated events, cooldown
  Sequences - the order events happened in, however they arrive
  Aggregations - different values count, repeated ones do not
  Filters - numbers and flags by value, an empty value matches nothing
  Windows - what they keep, when they are dropped, how much a rule reads

Connects to:
  correlation.py - evaluate_rule and CorrelationState under test
  conftest.py - rule stores the rule of each test
"""

from collections.abc import Callable
from datetime import datetime, timedelta, UTC
from itertools import permutations
from typing import Any

import pytest

from app.config import settings
from app.engine import correlation
from app.engine.correlation import CorrelationState, EvaluationResult, evaluate_rule
from app.models.CorrelationRule import CorrelationRule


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


def test_quiet_groups_are_forgotten(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    monkeypatch.setattr(correlation.time, "monotonic", lambda: clock[0])
    replay = Replay(rule(threshold = 2, window_seconds = 60))
    replay.send(0, source_ip = "203.0.113.1")
    clock[0] = 50
    replay.send(50, source_ip = "203.0.113.2")

    clock[0] = 70
    replay.state.forget_quiet_groups()
    remaining = {group for _, group in replay.state._windows}
    assert remaining == {"203.0.113.2"}


def test_a_late_event_does_not_repeat_an_alert(
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    monkeypatch.setattr(correlation.time, "monotonic", lambda: clock[0])
    cooldown = settings.CORRELATION_COOLDOWN_SECONDS
    replay = Replay(rule(threshold = 3, window_seconds = 2 * cooldown))
    assert [bool(replay.send(second)) for second in (0, 10, 20)] == [False, False, True]

    clock[0] = cooldown + 100
    replay.state.forget_quiet_groups()
    assert replay.send(-4 * cooldown) is None, "too old to count"
    assert replay.send(15) is None, "inside the window"

    clock[0] = 4 * cooldown
    replay.state.forget_quiet_groups()
    assert (replay.state._windows, replay.state._cooldowns) == ({}, {})


def test_a_window_keeps_only_what_the_rule_needs(rule) -> None:
    replay = Replay(distinct_queries(rule))
    replay.send(0, "dns_query", query = "a.example", message = "x" * 10_000)
    (window,
     ) = replay.state._windows.values()
    assert window.entries[0].marks == ("a.example",
                                       )


class Unreadable(list[Any]):
    """
    A window that fails the test when a rule goes through all of it
    """
    def __iter__(self) -> Any:
        raise AssertionError("read every event again")


@pytest.mark.parametrize(
    ("make",
     "earlier",
     "latest"),
    [
        (lambda rule: rule(threshold = 9),
         ["login_failure"] * 3,
         "login_failure"),
        (distinct_queries,
         ["dns_query"] * 3,
         "dns_query"),
        (
            brute_force_then_login,
            ["login_success",
             "login_failure",
             "login_failure"],
            "login_failure",
        ),
        (brute_force_then_login,
         ["login_success"] * 3,
         "login_success"),
    ],
    ids = ["threshold",
           "aggregation",
           "first step",
           "last step"],
)
def test_one_more_event_does_not_make_a_rule_read_the_whole_window(
    make: Callable[...,
                   CorrelationRule],
    earlier: list[str],
    latest: str,
    rule,
) -> None:
    replay = Replay(make(rule))
    for second, event_type in enumerate(earlier):
        replay.send(second, event_type, query = "a.example")

    (window,
     ) = replay.state._windows.values()
    window.entries = Unreadable(window.entries)
    assert replay.send(5, latest, query = "a.example") is None


def test_an_edited_rule_starts_counting_again(rule) -> None:
    replay = Replay(distinct_queries(rule))
    for name in ("a.example", "b.example"):
        replay.send(0, "dns_query", query = name, hostname = "one-host")

    replay.rule.conditions = replay.rule.conditions | {"aggregation_field": "hostname"}
    assert replay.send(1, "dns_query", query = "c", hostname = "one-host") is None
