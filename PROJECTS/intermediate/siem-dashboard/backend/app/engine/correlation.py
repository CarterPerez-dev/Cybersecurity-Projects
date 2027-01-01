"""
©AngelaMos | 2026
correlation.py

Rule evaluation logic and the correlation engine

Implements three rule types (threshold, sequence, aggregation) on top
of sliding windows per rule and group. Time is the event's own timestamp
and never the clock, so replaying yesterday's events through a rule gives
the same alerts the engine would have raised.

A group keeps each of its events once, in the order of time. A rule looks at
every window around the new event, whenever the others in it have arrived, and
reports the latest one that fits. Of an event it keeps the time, the ID, and
what the rule needs of it. Whole events would let a flood of large ones fill the
memory.

Nobody tells the engine how late a source is. It only sees fronts, the times up
to which somebody has reported. An event moves the front behind it along, or
opens one if none is within a window. A front keeps the events of the two
windows behind it. One is what a rule looks back on. The other one is for
sources that are a little late.

An alert silences its group for the cooldown, before and after the newest
event behind it, and alerts with less than two cooldowns between them are
remembered as one attack. Events and attacks stay until there are more than
CORRELATION_MAX_EVENTS in all groups together. Then the front goes that was
quiet the longest, with the events that no other one keeps.

All of this lives in the memory of one process. That is why the engine
is its own process: with two of them, each would see only part of the
events and neither would reach a threshold.

Key exports:
  CorrelationEngine - consumes the log stream and raises alerts
  CorrelationState - the events and the reported attacks of every group
  evaluate_rule - evaluates one rule against one event

Connects to:
  config.py - reads CORRELATION_* and STREAM settings
  core/logs.py, core/streaming.py - outages and the consumer group
  engine/pipeline.py - calls publish_waiting_events
  models/Alert.py, CorrelationRule.py, LogEvent.py - what it reads and writes
  controllers/rule_ctrl.py - imports CorrelationState, evaluate_rule for testing
  cli.py - runs the engine
"""

import math
import time
import threading
from bisect import bisect_left, bisect_right
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from itertools import chain
from operator import attrgetter
from typing import Any
from weakref import WeakValueDictionary

import structlog
from bson import ObjectId
from mongoengine import OperationError
from pymongo.errors import PyMongoError
from redis.exceptions import RedisError

from app.config import settings
from app.core.logs import Outage
from app.core.streaming import (
    StreamMessage,
    ack_message,
    ensure_consumer_group,
    read_new,
    read_unfinished,
)
from app.engine.pipeline import publish_waiting_events
from app.models.Alert import MAX_MATCHED_IDS, Alert
from app.models.CorrelationRule import (
    MAX_WINDOW_EVENTS,
    CorrelationRule,
    RuleType,
)
from app.models.LogEvent import LogEvent


logger = structlog.get_logger()

MAX_VALUE_LENGTH = 1024
KEPT_WINDOWS = 2
REMEMBERED_ATTACKS = 10_000

GroupKey = int
Mark = int
Tally = dict[Mark, int]
Conditions = dict[str, Any]
Attack = tuple[float, float]
by_timestamp = attrgetter("timestamp")


@dataclass(frozen = True, slots = True)
class KeptEvent:
    """
    One event of a group, reduced to what its rule will ask about it
    """
    timestamp: float
    event_id: str
    marks: tuple[Mark, ...]


@dataclass(slots = True, eq = False)
class Front:
    """
    The time up to which some source has reported about a group
    """
    timestamp: float


@dataclass(frozen = True, slots = True, weakref_slot = True)
class Terms:
    """
    What a rule asks for and how far back, shared by all of its groups
    """
    conditions: Conditions
    window_seconds: float


@dataclass(slots = True, eq = False)
class Group:
    """
    The events of one rule and group in the order of time, and what it reported
    """
    key: GroupKey
    terms: Terms
    events: list[KeptEvent] = field(default_factory = list)
    fronts: list[Front] = field(default_factory = list)
    attacks: tuple[Attack, ...] = ()
    tally: Tally | None = None
    tallied: int = 0

    @property
    def size(self) -> int:
        """
        How many places the group takes, at least one for each front
        """
        return max(len(self.events), len(self.fronts)) + len(self.attacks)

    def is_cooling_down(self, at: float) -> bool:
        """
        Check if the rule fired for this group shortly before or after a time
        """
        cooldown = settings.CORRELATION_COOLDOWN_SECONDS
        return any(_is_near(attack, at, cooldown) for attack in self.attacks_around(at))

    def attacks_around(self, at: float) -> tuple[Attack, ...]:
        """
        Find the last attack that began before a time, and the one after it
        """
        after = bisect_right(self.attacks, (at, math.inf))
        before = max(after - 1, 0)
        return self.attacks[before : after + 1]

    def report(self, at: float) -> None:
        """
        Remember an alert as part of the attack around it, or as a new one
        """
        gap = 2 * settings.CORRELATION_COOLDOWN_SECONDS
        same = [
            attack for attack in self.attacks_around(at) if _is_near(attack, at, gap)
        ]
        times = [at, *chain(*same)]
        others = [attack for attack in self.attacks if attack not in same]
        newest = others[-REMEMBERED_ATTACKS :]
        self.attacks = tuple(sorted((*newest, (min(times), max(times)))))

    def follow(self, at: float) -> Front:
        """
        Return the front that reports about a time, moved or opened if need be
        """
        reach = self.terms.window_seconds
        place = bisect_left(self.fronts, at, key = by_timestamp)
        if place == len(self.fronts) or self.fronts[place].timestamp - at > reach:
            if place > 0 and at - self.fronts[place - 1].timestamp <= reach:
                place -= 1
                self.fronts[place].timestamp = at
            else:
                self.fronts.insert(place, Front(at))
        self._trim(place, coming = 1)
        return self.fronts[place]

    def close(self, front: Front) -> None:
        """
        Give up a front, and the events that no other one keeps
        """
        place = bisect_left(self.fronts, front.timestamp, key = by_timestamp)
        del self.fronts[place]
        self._trim(place, coming = 0)

    def add(self, event: KeptEvent) -> None:
        """
        Put an event in its place in the order of time, where it counts once
        """
        end = self._place_after(event.timestamp)
        for place in range(self._place_of(event.timestamp), end):
            if self.events[place].event_id == event.event_id:
                return
        self.events.insert(end, event)
        if self.tally is not None:
            _count(self.tally, event)
            self.tallied = max(self.tallied, len(self.events))

    def restart(self, terms: Terms) -> None:
        """
        Forget the events, because the rule asks for something else now
        """
        self.terms = terms
        self.events.clear()
        self.tally = None

    def ends_around(self, at: float) -> range:
        """
        Find the places where a window with an event of this time can end
        """
        cooldown = settings.CORRELATION_COOLDOWN_SECONDS
        around = self.attacks_around(at)
        silenced = [first - cooldown for first, _ in around if first > at]
        latest = min([at + self.terms.window_seconds, *silenced])
        return range(self._place_after(at) - 1, self._place_after(latest))

    def begin_of(self, end: int) -> int:
        """
        Find the first event of the window that ends at a place
        """
        return self._place_of(self.events[end].timestamp - self.terms.window_seconds)

    def window_to(self, end: int) -> list[KeptEvent]:
        """
        Return the events of the window that ends at a place
        """
        begin = self.begin_of(end)
        return self.events[begin : end + 1]

    def tally_for(self, needed: int) -> Tally:
        """
        Return the tally, or an empty one while there are fewer events than needed
        """
        if len(self.events) < needed:
            return {}
        if self.tally is None:
            self.tally = {}
            self.tallied = len(self.events)
            for event in self.events:
                _count(self.tally, event)
        return self.tally

    def _trim(self, place: int, coming: int) -> None:
        """
        Drop what a front no longer keeps, back to the front before it
        """
        begin, end = 0, len(self.events)
        if place > 0:
            begin = self._place_after(self.fronts[place - 1].timestamp)
        if place < len(self.fronts):
            front = self.fronts[place].timestamp
            end = max(
                self._place_of(front - KEPT_WINDOWS * self.terms.window_seconds),
                self._place_after(front) + coming - MAX_WINDOW_EVENTS,
            )
        if self.tally is not None:
            for event in self.events[begin : end]:
                _discount(self.tally, event)
        del self.events[begin : end]
        if len(self.events) <= self.tallied / 2:
            self.tally = None

    def _place_of(self, at: float) -> int:
        """
        Find the first event at a time or later
        """
        return bisect_left(self.events, at, key = by_timestamp)

    def _place_after(self, at: float) -> int:
        """
        Find the first event later than a time
        """
        return bisect_right(self.events, at, key = by_timestamp)


def _is_near(attack: Attack, at: float, distance: float) -> bool:
    """
    Check if a time lies within an attack, or less than a distance from it
    """
    first, last = attack
    return first - distance < at < last + distance


def _count(tally: Tally, event: KeptEvent) -> None:
    """
    Add the marks of an event to a tally
    """
    for mark in event.marks:
        tally[mark] = tally.get(mark, 0) + 1


def _discount(tally: Tally, event: KeptEvent) -> None:
    """
    Take the marks of an event out of a tally
    """
    for mark in event.marks:
        tally[mark] -= 1
        if tally[mark] == 0:
            del tally[mark]


@dataclass(frozen = True)
class EvaluationResult:
    """
    Outcome of a rule that fired, with the newest of the events behind it
    """
    group: Group
    fired_at: float
    group_value: str
    matched_event_count: int
    matched_event_ids: list[str]


class CorrelationState:
    """
    The groups of every rule, with the longest quiet front first in line to go
    """
    def __init__(self) -> None:
        self._terms: WeakValueDictionary[ObjectId, Terms] = WeakValueDictionary()
        self._groups: dict[GroupKey, Group] = {}
        self._fronts: OrderedDict[Front, Group] = OrderedDict()
        self._size = 0

    def group(self, rule: CorrelationRule, value: str) -> Group:
        """
        Return a group of a rule, without its events if the rule was edited
        """
        terms = self._terms.get(rule.id)
        if terms is None or terms.conditions != rule.conditions:
            window_seconds = float(rule.conditions["window_seconds"])
            terms = self._terms[rule.id] = Terms(rule.conditions, window_seconds)

        key = hash((rule.id, value))
        group = self._groups.get(key)
        if group is None:
            return Group(key, terms)
        if group.terms is not terms:
            before = group.size
            group.restart(terms)
            self._size += group.size - before
        return group

    def record(self, group: Group, event: KeptEvent) -> None:
        """
        Add an event to its group, in the place of the longest quiet ones
        """
        before = group.size
        front = group.follow(event.timestamp)
        group.add(event)
        self._groups[group.key] = self._fronts[front] = group
        self._fronts.move_to_end(front)
        self._make_room(group.size - before)

    def refresh(self, group: Group) -> None:
        """
        Keep a group from being forgotten, for an event that is not kept
        """
        self._fronts.move_to_end(group.fronts[-1])

    def mark_fired(self, result: EvaluationResult) -> None:
        """
        Start the cooldown once the alert is safely stored
        """
        before = result.group.size
        result.group.report(result.fired_at)
        self._make_room(result.group.size - before)

    def forget_before(self, timestamp: float) -> None:
        """
        Give up fronts that are over, which only a replay in order can know
        """
        while self._fronts and next(iter(self._fronts)).timestamp < timestamp:
            self._close_quietest()

    def _make_room(self, places: int) -> None:
        """
        Take places, and give up the longest quiet fronts if those are too many
        """
        self._size += places
        while self._size > settings.CORRELATION_MAX_EVENTS and len(self._fronts) > 1:
            self._close_quietest()

    def _close_quietest(self) -> None:
        """
        Give up the front that was quiet the longest, and a group without any
        """
        front, group = self._fronts.popitem(last = False)
        self._size -= group.size
        group.close(front)
        if group.fronts:
            self._size += group.size
        else:
            del self._groups[group.key]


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

    at = timestamp.timestamp()
    group = state.group(rule, group_value)
    if group.is_cooling_down(at):
        state.refresh(group)
        return None

    state.record(group, KeptEvent(at, event_id, marks))
    matched = logic.check(conditions, group, group.ends_around(at))
    if matched is None:
        return None
    newest = matched[-MAX_MATCHED_IDS :]
    return EvaluationResult(
        group = group,
        fired_at = matched[-1].timestamp,
        group_value = group_value,
        matched_event_count = len(matched),
        matched_event_ids = [event.event_id for event in newest],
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
    A hash of the value to tell apart from others, if the event has one
    """
    if not _matches(fields, conditions["event_filter"]):
        return None
    value = _as_text(fields.get(conditions["aggregation_field"]))
    return () if value is None else (hash(value),
                                     )


def _threshold_met(
    conditions: Conditions,
    group: Group,
    ends: range,
) -> list[KeptEvent] | None:
    """
    Fire when enough events fall inside a window
    """
    needed = conditions["threshold"]
    for end in reversed(ends):
        first = end + 1 - needed
        if first < 0:
            return None
        took = group.events[end].timestamp - group.events[first].timestamp
        if took <= group.terms.window_seconds:
            return group.window_to(end)
    return None


def _distinct_met(
    conditions: Conditions,
    group: Group,
    ends: range,
) -> list[KeptEvent] | None:
    """
    Fire when a field takes enough different values inside a window
    """
    needed = conditions["threshold"]
    if len(group.tally_for(needed)) < needed:
        return None

    found = None
    first = begin = group.begin_of(ends.start)
    tally: Tally = {}
    for end, event in enumerate(group.events[first : ends.stop], first):
        _count(tally, event)
        oldest = event.timestamp - group.terms.window_seconds
        while group.events[begin].timestamp < oldest:
            _discount(tally, group.events[begin])
            begin += 1
        if len(tally) >= needed:
            found = end
    return None if found is None else group.window_to(found)


def _sequence_met(
    conditions: Conditions,
    group: Group,
    ends: range,
) -> list[KeptEvent] | None:
    """
    Fire when every step happened in order, up to the newest event that fits
    """
    counts = [step.get("count", 1) for step in conditions["steps"]]
    tally = group.tally_for(sum(counts))
    if any(tally.get(number, 0) < count for number, count in enumerate(counts)):
        return None
    if not any(len(counts) - 1 in group.events[end].marks for end in ends):
        return None
    end = ends.start if len(ends) == 1 else _end_of_sequence(counts, group, ends)
    if end is None:
        return None

    steps = [number for number, count in enumerate(counts) for _ in range(count)]
    matched: list[KeptEvent] = []
    for event in group.window_to(end):
        place = min(len(matched), len(steps) - 1)
        if steps[place] in event.marks:
            matched[place :] = [event]
    return matched if len(matched) == len(steps) else None


def _end_of_sequence(counts: list[int], group: Group, ends: range) -> int | None:
    """
    Find the last place where all steps are complete inside a window
    """
    found = None
    last = len(counts) - 1
    begun = [[-math.inf] * count for count in counts]
    first = group.begin_of(ends.start)
    for end, event in enumerate(group.events[first : ends.stop], first):
        for step in reversed(event.marks):
            if step == 0:
                begun[0].append(event.timestamp)
            else:
                begun[step].append(begun[step - 1][-counts[step - 1]])
        if last in event.marks and end >= ends.start:
            took = event.timestamp - begun[last][-counts[last]]
            found = end if took <= group.terms.window_seconds else found
    return found


@dataclass(frozen = True)
class RuleLogic:
    """
    What a rule type notes about an event, and when it fires
    """
    mark: Callable[[Conditions, dict[str, Any]], tuple[Mark, ...] | None]
    check: Callable[[Conditions, Group, range], list[KeptEvent] | None]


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
        self._outage = Outage("correlation_interrupted", "correlation_resumed")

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
            except (RedisError, PyMongoError, OperationError) as exc:
                self._outage.failed(exc)
            except Exception:
                logger.exception("correlation_engine_error")
            else:
                self._outage.worked()
                continue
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
        the rules are loaded again, so it never stops the others. The same
        goes for one whose alert is refused. If MongoDB is the one that
        fails, the event has to come back
        """
        fields = LogEvent.rule_fields(event)
        for rule in self._enabled_rules():
            try:
                self._apply(rule, event, fields)
            except (PyMongoError, OperationError):
                raise
            except Exception:
                logger.exception("rule_failed", rule_name = rule.name)
                self._rules = [other for other in self._rules if other.id != rule.id]

    def _apply(
        self,
        rule: CorrelationRule,
        event: LogEvent,
        fields: dict[str,
                     Any],
    ) -> None:
        """
        Evaluate one rule and raise its alert if it fires
        """
        result = evaluate_rule(
            rule,
            str(event.id),
            event.timestamp,
            fields,
            self._state,
        )
        if result is None:
            return
        Alert.create_from_rule(rule = rule, result = result)
        self._state.mark_fired(result)
        logger.info(
            "alert_generated",
            rule_name = rule.name,
            group_value = result.group_value,
            matched_count = result.matched_event_count,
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
        Publish what was stored while the stream was down, at a fixed interval
        """
        now = time.monotonic()
        if now - self._swept_at <= settings.CORRELATION_SWEEP_SECONDS:
            return
        self._swept_at = now
        try:
            if published := publish_waiting_events():
                logger.info("waiting_events_published", count = published)
        except (PyMongoError, OperationError) as exc:
            logger.warning("waiting_events_not_published", error = str(exc))
        except Exception:
            logger.exception("waiting_events_not_published")
