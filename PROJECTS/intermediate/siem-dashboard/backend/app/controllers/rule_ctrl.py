"""
©AngelaMos | 2026
rule_ctrl.py

Business logic for correlation rule management

CRUD operations plus a test function that replays historical log
events through a rule using an isolated CorrelationState, returning
what alerts would have fired without touching production state or
publishing real alerts. A busy system has more events in a day than one
request can evaluate, so a test ends after RULE_TEST_SECONDS and says
whether it got through all of them. Each web worker runs one at a time.

Key exports:
  list_rules, get_rule, create_rule, update_rule, delete_rule, test_rule

Connects to:
  config.py - reads the RULE_TEST_* settings and the cooldown
  models/CorrelationRule.py - CRUD operations
  models/LogEvent.py - reads historical events for test_rule
  engine/correlation.py - imports CorrelationState, evaluate_rule
  schemas/rule.py - calls check_conditions when conditions change
  routes/rules.py - called from route handlers
"""

import threading
import time
from typing import Any
from datetime import datetime, timedelta, UTC

from flask import g

from app.config import settings
from app.core.errors import ConflictError, ValidationError
from app.engine.correlation import (
    CorrelationState,
    evaluate_rule,
)
from app.models.CorrelationRule import CorrelationRule, RuleType
from app.models.LogEvent import LogEvent
from app.schemas.rule import check_conditions


replay_lock = threading.Lock()


def list_rules() -> list[Any]:
    """
    Return all correlation rules
    """
    return list(CorrelationRule.objects.order_by("-created_at"))  # type: ignore[no-untyped-call]


def get_rule(rule_id: str) -> CorrelationRule:
    """
    Return a single correlation rule by ID
    """
    return CorrelationRule.get_by_id(rule_id)


def create_rule() -> CorrelationRule:
    """
    Create a new correlation rule from validated request data
    """
    rule = CorrelationRule(**g.validated.model_dump())
    rule.save()  # type: ignore[no-untyped-call]
    return rule


def update_rule(rule_id: str) -> CorrelationRule:
    """
    Partially update an existing correlation rule
    """
    rule = CorrelationRule.get_by_id(rule_id)
    updates = g.validated.changes()
    if not updates:
        raise ValidationError("No fields to update")
    if "conditions" in updates:
        try:
            updates["conditions"] = check_conditions(
                RuleType(rule.rule_type),
                updates["conditions"],
            )
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

    for field_name, value in updates.items():
        setattr(rule, field_name, value)
    rule.save()  # type: ignore[no-untyped-call]
    return rule


def delete_rule(rule_id: str) -> dict[str, Any]:
    """
    Delete a correlation rule by ID
    """
    rule = CorrelationRule.get_by_id(rule_id)
    rule.delete()  # type: ignore[no-untyped-call]
    return {"deleted": True}


def test_rule(rule_id: str) -> dict[str, Any]:
    """
    Simulate a rule against historical log events and return matches

    The engine works in event time, so replaying stored events in order
    gives the alerts it would have raised when they happened
    """
    rule = CorrelationRule.get_by_id(rule_id)
    if not replay_lock.acquire(blocking = False):
        raise ConflictError("Another rule is being tested, try again in a moment")
    try:
        return _replay(rule, g.validated.hours)
    finally:
        replay_lock.release()


def _replay(rule: CorrelationRule, hours: int) -> dict[str, Any]:
    """
    Evaluate a rule on stored events until they or the time run out
    """
    since = datetime.now(UTC) - timedelta(hours = hours)
    deadline = time.monotonic() + settings.RULE_TEST_SECONDS
    remembered = max(
        rule.conditions["window_seconds"],
        settings.CORRELATION_COOLDOWN_SECONDS,
    )
    state = CorrelationState()
    evaluated = 0
    fired = 0
    is_complete = True
    alerts: list[dict[str, Any]] = []
    for event in LogEvent.walk(since):
        if time.monotonic() > deadline:
            is_complete = False
            break
        evaluated += 1
        state.forget_before(event["timestamp"].timestamp() - remembered)
        result = evaluate_rule(
            rule,
            str(event["_id"]),
            event["timestamp"],
            LogEvent.rule_fields(event),
            state,
        )
        if result is None:
            continue
        state.mark_fired(result)
        fired += 1
        if fired <= settings.RULE_TEST_MAX_ALERTS:
            alerts.append(
                {
                    "group_value": result.group_value,
                    "matched_event_count": result.matched_event_count,
                    "matched_event_ids": result.matched_event_ids,
                }
            )

    return {
        "rule_id": str(rule.id),
        "rule_name": rule.name,
        "events_evaluated": evaluated,
        "is_complete": is_complete,
        "alerts_would_fire": fired,
        "alerts": alerts,
    }
