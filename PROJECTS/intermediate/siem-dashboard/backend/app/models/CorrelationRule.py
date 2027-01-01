"""
©AngelaMos | 2026
CorrelationRule.py

MongoEngine model for correlation detection rules

Stores rule definitions including type, conditions dict, severity,
MITRE mappings, and enabled flag. get_enabled_rules is called by
the correlation engine on a TTL-cached basis to avoid per-event
database queries.

Key exports:
  CorrelationRule - rule document with get_enabled_rules class method
  RuleType - StrEnum of supported evaluation strategies
  MAX_WINDOW_EVENTS - how many events of a group the engine keeps for one source,
    and so the most a rule can ask for

Connects to:
  models/Base.py - extends BaseDocument, uses JSONField
  models/LogEvent.py - imports Severity for field choices
  engine/correlation.py - calls get_enabled_rules, uses RuleType, MAX_WINDOW_EVENTS
  controllers/rule_ctrl.py - CRUD and test operations
  schemas/rule.py - imports RuleType, MAX_WINDOW_EVENTS
"""

from typing import Any
from enum import StrEnum

from mongoengine import (
    StringField,
    BooleanField,
)

from app.models.Base import BaseDocument, JSONField
from app.models.LogEvent import Severity


MAX_WINDOW_EVENTS = 10_000


class RuleType(StrEnum):
    """
    Supported correlation rule evaluation strategies
    """
    THRESHOLD = "threshold"
    SEQUENCE = "sequence"
    AGGREGATION = "aggregation"


class CorrelationRule(BaseDocument):
    """
    Correlation rule with conditions and evaluation metadata
    """
    meta: dict[str, Any] = {  # noqa: RUF012
        "collection": "correlation_rules",
        "ordering": ["-created_at"],
        "indexes": ["enabled", "rule_type"],
    }

    name = StringField(required = True, unique = True)
    description = StringField(default = "")
    rule_type = StringField(
        required = True,
        choices = [t.value for t in RuleType],
    )
    conditions = JSONField(required = True)
    severity = StringField(
        required = True,
        choices = [s.value for s in Severity],
    )
    enabled = BooleanField(default = True)
    mitre_tactic = StringField()
    mitre_technique = StringField()

    @classmethod
    def get_enabled_rules(cls) -> list[Any]:
        """
        Return all rules that are currently enabled
        """
        return list(cls.objects(enabled = True))  # type: ignore[no-untyped-call]
