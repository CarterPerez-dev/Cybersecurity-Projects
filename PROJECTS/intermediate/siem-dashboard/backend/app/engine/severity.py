"""
©AngelaMos | 2026
severity.py

Severity classification for normalized log events

Classifies events by matching their text, which includes the event type,
against pre-compiled regexes across four tiers (critical, high, medium,
low). A few event types whose name says nothing to a pattern have a
severity of their own, and the text can only raise it. Called immediately
after normalization for every ingested and scenario-generated event.

Key exports:
  classify - returns a Severity string for a normalized event dict

Connects to:
  models/LogEvent.py - imports Severity for return values
  engine/pipeline.py - calls classify before persisting
"""

import re
from typing import Any

from app.models.LogEvent import Severity


CRITICAL_PATTERNS = [
    re.compile(r"privilege.?escalat",
               re.IGNORECASE),
    re.compile(r"root.?compromise",
               re.IGNORECASE),
    re.compile(r"data.?exfiltrat",
               re.IGNORECASE),
    re.compile(r"ransomware",
               re.IGNORECASE),
    re.compile(r"command.?and.?control",
               re.IGNORECASE),
    re.compile(r"c2.?beacon",
               re.IGNORECASE),
]

HIGH_PATTERNS = [
    re.compile(r"brute.?force",
               re.IGNORECASE),
    re.compile(r"lateral.?movement",
               re.IGNORECASE),
    re.compile(r"reverse.?shell",
               re.IGNORECASE),
    re.compile(r"malware",
               re.IGNORECASE),
    re.compile(r"exploit",
               re.IGNORECASE),
    re.compile(r"unauthorized.?access",
               re.IGNORECASE),
]

MEDIUM_PATTERNS = [
    re.compile(r"login.?fail",
               re.IGNORECASE),
    re.compile(r"authentication.?fail",
               re.IGNORECASE),
    re.compile(r"suspicious",
               re.IGNORECASE),
    re.compile(r"port.?scan",
               re.IGNORECASE),
    re.compile(r"denied",
               re.IGNORECASE),
    re.compile(r"blocked",
               re.IGNORECASE),
]

LOW_PATTERNS = [
    re.compile(r"warning",
               re.IGNORECASE),
    re.compile(r"policy.?violation",
               re.IGNORECASE),
    re.compile(r"anomal",
               re.IGNORECASE),
]

SEVERITY_TIERS = [
    (Severity.CRITICAL,
     CRITICAL_PATTERNS),
    (Severity.HIGH,
     HIGH_PATTERNS),
    (Severity.MEDIUM,
     MEDIUM_PATTERNS),
    (Severity.LOW,
     LOW_PATTERNS),
]

EVENT_TYPE_SEVERITY = {
    "c2_communication": Severity.HIGH,
    "firewall_deny": Severity.MEDIUM,
    "ids_alert": Severity.MEDIUM,
}


def classify(normalized: dict[str, Any]) -> str:
    """
    Return the highest severity that the event type or the text stands for
    """
    by_type = EVENT_TYPE_SEVERITY.get(normalized.get("event_type", ""))
    searchable = _build_searchable_text(normalized)

    for severity, patterns in SEVERITY_TIERS:
        if severity == by_type:
            return severity
        if any(pattern.search(searchable) for pattern in patterns):
            return severity

    return Severity.INFO


def _build_searchable_text(normalized: dict[str, Any]) -> str:
    """
    Concatenate relevant fields into a single string for pattern matching

    The message comes from the raw event because only the generic
    normalizer carries it over
    """
    details = normalized.get("normalized", {})
    parts = [
        normalized.get("event_type"),
        normalized.get("raw",
                       {}).get("message"),
        details.get("signature_name"),
        details.get("classification"),
        details.get("command_line"),
    ]
    return " ".join(str(part) for part in parts if part)
