"""
©AngelaMos | 2026
correlation.py

Rule evaluation logic and the correlation engine

Implements three rule types (threshold, sequence, aggregation) on top
of a sliding window per rule and group. Time is the event's own
timestamp, not the clock, so replaying yesterday's events through a
rule gives the same alerts the engine would have raised. The one
exception is when to forget a quiet group, which goes by the clock.

The windows live in the memory of one process. That is why the engine
is its own process: with two of them, each would see only part of the
events and neither would reach a threshold.

Key exports:
  CorrelationEngine - consumes the log stream and raises alerts
  CorrelationState - sliding windows and cooldowns
  evaluate_rule - evaluates one rule against one event

Connects to:
  config.py - reads CORRELATION_* and STREAM settings
  core/streaming.py - consumer group functions
  engine/pipeline.py - calls publish_waiting_events
  models/Alert.py - calls Alert.create_from_rule on rule fire
  models/CorrelationRule.py - calls get_enabled_rules, uses RuleType
  models/LogEvent.py - loads the events behind stream messages
  controllers/rule_ctrl.py - imports CorrelationState, evaluate_rule for testing
  cli.py - runs the engine
"""

import time
import threading
from bisect import bisect_left, insort
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from operator import attrgetter
from typing import Any

import structlog

from app.config import settings
from app.core.streaming import (
    StreamMessage,
    ack_message,
    ensure_consumer_group,
    read_new,
    read_unfinished,
)
from app.engine.pipeline import publish_waiting_events
from app.models.Alert import Alert
from app.models.CorrelationRule import CorrelationRule, RuleType
from app.models.LogEvent import LogEvent


logger = structlog.get_logger()

MAX_VALUE_LENGTH = 1024

WindowKey = tuple[str, str]
Mark = str | int
Conditions = dict[str, Any]
by_timestamp = attrgetter("timestamp")


@dataclass(frozen = True)
class WindowEntry:
    """
    One event in a window, reduced to what its rule will ask about it

    The marks are the steps it can stand for in a sequence, or its value
    in an aggregation. Keeping whole events would let a flood of large
    ones fill the memory of the engine
    """
    timestamp: float
    event_id: str
    marks: tuple[Mark, ...]


@dataclass
class Window:
    """
    The recent events of one rule and group, oldest first

    The tally says how many of them carry each mark. Keeping it current
    is what lets a rule judge one more event without reading all the
    others again, however many a noisy group has
    """
    conditions: Conditions
    entries: list[WindowEntry] = field(default_factory = list)
    event_ids: set[str] = field(default_factory = set)
    tally: Counter[Mark] = field(default_factory = Counter)
    touched_at: float = 0.0

    def add(self, entry: WindowEntry) -> None:
        """
        Add an event and drop what is too old next to the newest one

        Events may arrive out of order, and one that is delivered twice
        counts once
        """
        if entry.event_id not in self.event_ids:
            insort(self.entries, entry, key = by_timestamp)
            self.event_ids.add(entry.event_id)
            self.tally.update(entry.marks)

        start = self.entries[-1].timestamp - self.conditions["window_seconds"]
        expired = bisect_left(self.entries, start, key = by_timestamp)
        for old in self.entries[: expired]:
            self.event_ids.discard(old.event_id)
            for mark in old.marks:
                self.tally[mark] -= 1
                if self.tally[mark] == 0:
                    del self.tally[mark]
        del self.entries[: expired]


@dataclass(frozen = True)
class Cooldown:
    """
    When a rule fired, in event time and by the engine's own clock
    """
    fired_at: float
    started_at: float


@dataclass(frozen = True)
class EvaluationResult:
    """
    Outcome of a rule that fired with matched event references
    """
    key: WindowKey
    fired_at: float
    matched_event_ids: list[str]

    @property
    def group_value(self) -> str:
        """
        The value the matched events have in common
        """
        return self.key[1]


class CorrelationState:
    """
    Sliding windows and cooldowns, one of each per rule and group
    """
    def __init__(self) -> None:
        self._windows: dict[WindowKey, Window] = {}
        self._cooldowns: dict[WindowKey, Cooldown] = {}

    def record(
        self,
        key: WindowKey,
        entry: WindowEntry,
        conditions: Conditions,
    ) -> Window:
        """
        Add an event to its window and return the window

        The marks in a window only mean something for the conditions they
        were made with, so an edited rule starts over
        """
        window = self._windows.get(key)
        if window is None or window.conditions != conditions:
            window = self._windows[key] = Window(conditions)
        window.touched_at = time.monotonic()
        window.add(entry)
        return window

    def is_cooling_down(self, key: WindowKey, at: float) -> bool:
        """
        Check if a rule recently fired for this group
        """
        cooldown = self._cooldowns.get(key)
        return (
            cooldown is not None
            and at - cooldown.fired_at < settings.CORRELATION_COOLDOWN_SECONDS
        )

    def mark_fired(self, result: EvaluationResult) -> None:
        """
        Start the cooldown once the alert is safely stored
        """
        self._cooldowns[result.key] = Cooldown(result.fired_at, time.monotonic())

    def forget_quiet_groups(self) -> None:
        """
        Drop windows and cooldowns that only a late event could still need

        Every address that ever sent an event would otherwise keep its
        own entry for as long as the engine runs. This goes by when an
        event arrived, because late events can carry any timestamp.

        A cooldown stays at least as long as its window. Without it, a
        late event would find the window that raised an alert and raise
        the same one again
        """
        now = time.monotonic()
        self._windows = {
            key: window
            for key, window in self._windows.items()
            if now - window.touched_at <= window.conditions["window_seconds"]
        }
        self._cooldowns = {
            key: cooldown
            for key, cooldown in self._cooldowns.items()
            if key in self._windows or now -
            cooldown.started_at <= settings.CORRELATION_COOLDOWN_SECONDS
        }


def evaluate_rule(
    rule: CorrelationRule,
    event_id: str,
    timestamp: datetime,
    fields: dict[str,
                 Any],
    state: CorrelationState,
) -> EvaluationResult | None:
    """
    Evaluate a single rule against an event and return a result if fired
    """
    conditions = rule.conditions
    logic = LOGIC[RuleType(rule.rule_type)]
    marks = logic.mark(conditions, fields)
    group_value = _as_text(fields.get(conditions["group_by"]))
    if marks is None or group_value is None:
        return None

    key = (str(rule.id), group_value)
    at = timestamp.timestamp()
    if state.is_cooling_down(key, at):
        return None

    entry = WindowEntry(at, event_id, marks)
    matched = logic.check(conditions, state.record(key, entry, conditions), entry)
    if matched is None:
        return None
    return EvaluationResult(
        key = key,
        fired_at = at,
        matched_event_ids = [event.event_id for event in matched],
    )


def _matches(fields: dict[str, Any], wanted: dict[str, Any]) -> bool:
    """
    Check if an event has all the values a filter asks for
    """
    return all(
        (text := _as_text(value)) is not None and text == _as_text(fields.get(name))
        for name, value in wanted.items()
    )


def _as_text(value: Any) -> str | None:
    """
    One comparable form for text, numbers and flags, None for the rest
    """
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str | int | float) and value != "":
        return str(value)[: MAX_VALUE_LENGTH]
    return None


def _mark_match(
    conditions: Conditions,
    fields: dict[str,
                 Any],
) -> tuple[Mark,
           ...] | None:
    """
    Nothing to remember about an event that only has to be counted
    """
    return () if _matches(fields, conditions["event_filter"]) else None


def _mark_steps(
    conditions: Conditions,
    fields: dict[str,
                 Any],
) -> tuple[Mark,
           ...] | None:
    """
    The numbers of the steps an event can stand for
    """
    return tuple(
        number for number, step in enumerate(conditions["steps"])
        if _matches(fields, step["event_filter"])
    ) or None


def _mark_value(
    conditions: Conditions,
    fields: dict[str,
                 Any],
) -> tuple[Mark,
           ...] | None:
    """
    The value to tell apart from others, if the event has one
    """
    if not _matches(fields, conditions["event_filter"]):
        return None
    value = _as_text(fields.get(conditions["aggregation_field"]))
    return () if value is None else (value,
                                     )


def _threshold_met(
    conditions: Conditions,
    window: Window,
    _latest: WindowEntry,
) -> list[WindowEntry] | None:
    """
    Fire when enough events fall inside the window
    """
    return window.entries if len(window.entries) >= conditions["threshold"] else None


def _sequence_met(
    conditions: Conditions,
    window: Window,
    latest: WindowEntry,
) -> list[WindowEntry] | None:
    """
    Fire when every step happened, each one after the step before it

    Most events cannot complete a sequence, and that is known without
    reading the window: a step has too few events, or the newest event
    is not the last step
    """
    missing = [step.get("count", 1) for step in conditions["steps"]]
    if any(window.tally[number] < count for number, count in enumerate(missing)):
        return None
    is_newest = window.entries[-1].event_id == latest.event_id
    if is_newest and len(missing) - 1 not in latest.marks:
        return None

    matched: list[WindowEntry] = []
    step = 0
    for entry in window.entries:
        if step not in entry.marks:
            continue
        matched.append(entry)
        missing[step] -= 1
        if missing[step] == 0:
            step += 1
        if step == len(missing):
            return matched
    return None


def _distinct_met(
    conditions: Conditions,
    window: Window,
    _latest: WindowEntry,
) -> list[WindowEntry] | None:
    """
    Fire when a field takes enough different values
    """
    return window.entries if len(window.tally) >= conditions["threshold"] else None


@dataclass(frozen = True)
class RuleLogic:
    """
    What a rule type notes about an event, and when it fires
    """
    mark: Callable[[Conditions, dict[str, Any]], tuple[Mark, ...] | None]
    check: Callable[[Conditions, Window, WindowEntry], list[WindowEntry] | None]


LOGIC: dict[RuleType,
            RuleLogic] = {
                RuleType.THRESHOLD: RuleLogic(_mark_match,
                                              _threshold_met),
                RuleType.SEQUENCE: RuleLogic(_mark_steps,
                                             _sequence_met),
                RuleType.AGGREGATION: RuleLogic(_mark_value,
                                                _distinct_met),
            }


class CorrelationEngine:
    """
    Consumes log events and evaluates correlation rules
    """
    def __init__(self, stop: threading.Event) -> None:
        self._stop = stop
        self._state = CorrelationState()
        self._rules: list[CorrelationRule] = []
        self._rules_loaded_at = float("-inf")
        self._swept_at = float("-inf")

    def run(self) -> None:
        """
        Read and evaluate events until told to stop

        The first reads, and the ones after a failure, collect what was
        received but never finished. Only then does the engine move on
        to new events
        """
        has_unfinished = True
        while not self._stop.is_set():
            try:
                if has_unfinished:
                    ensure_consumer_group(settings.LOG_STREAM_KEY)
                    messages = read_unfinished(settings.LOG_STREAM_KEY)
                    has_unfinished = bool(messages)
                else:
                    messages = read_new(settings.LOG_STREAM_KEY)
                self.process(messages)
                self._sweep()
            except Exception:
                logger.exception("correlation_engine_error")
                has_unfinished = True
                self._swept_at = float("-inf")
                self._stop.wait(settings.CORRELATION_ERROR_BACKOFF_SECONDS)

    def process(self, messages: list[StreamMessage]) -> None:
        """
        Evaluate a batch, acknowledging each event once it is dealt with
        """
        ids = [payload.get("id") for _, payload in messages]
        stored = LogEvent.objects(id__in = ids)  # type: ignore[no-untyped-call]
        events = {str(event.id): event for event in stored}
        for (message_id, _), event_id in zip(messages, ids, strict = True):
            if event_id in events:
                self._evaluate(events[event_id])
            else:
                logger.warning("event_not_found", event_id = event_id)
            ack_message(settings.LOG_STREAM_KEY, message_id)

    def _evaluate(self, event: LogEvent) -> None:
        """
        Run every enabled rule on one event

        A rule that cannot be evaluated is reported and left out until
        the rules are loaded again, so it never stops the others
        """
        fields = event.rule_fields()
        for rule in self._enabled_rules():
            try:
                result = evaluate_rule(
                    rule,
                    str(event.id),
                    event.timestamp,
                    fields,
                    self._state,
                )
            except Exception:
                logger.exception("rule_evaluation_failed", rule_name = rule.name)
                self._rules = [other for other in self._rules if other.id != rule.id]
                continue
            if result is None:
                continue

            Alert.create_from_rule(
                rule = rule,
                matched_event_ids = result.matched_event_ids,
                group_value = result.group_value,
            )
            self._state.mark_fired(result)
            logger.info(
                "alert_generated",
                rule_name = rule.name,
                group_value = result.group_value,
                matched_count = len(result.matched_event_ids),
            )

    def _enabled_rules(self) -> list[CorrelationRule]:
        """
        Return cached rules, refreshing if the cache TTL has expired
        """
        now = time.monotonic()
        if now - self._rules_loaded_at > settings.CORRELATION_RULE_CACHE_SECONDS:
            self._rules = CorrelationRule.get_enabled_rules()
            self._rules_loaded_at = now
        return self._rules

    def _sweep(self) -> None:
        """
        Look after what no new event would bring up, at a fixed interval

        That is the memory of groups that went quiet, and events that were
        stored while the stream was unavailable
        """
        now = time.monotonic()
        if now - self._swept_at > settings.CORRELATION_SWEEP_SECONDS:
            self._state.forget_quiet_groups()
            if published := publish_waiting_events():
                logger.info("waiting_events_published", count = published)
            self._swept_at = now
