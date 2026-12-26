"""
©AngelaMos | 2026
base.py
"""

import re
from dataclasses import dataclass, field
from typing import Protocol
from collections.abc import Callable


@dataclass(frozen = True, slots = True)
class DetectionRule:
    """
    A single detection rule combining regex, validation, and context

    A pattern that also covers the label in front of a value names the
    value itself with a group called "value". Set boost_needs_context for
    a number that means little without its label. Until a context keyword
    is found, its checksum counts for nothing, and a finding nearby does
    not lift it over the reporting threshold.
    """
    rule_id: str
    rule_name: str
    pattern: re.Pattern[str]
    base_score: float
    context_keywords: list[str] = field(default_factory = list)
    validator: Callable[[str], bool] | None = None
    boost_needs_context: bool = False
    compliance_frameworks: list[str] = field(default_factory = list)


@dataclass(frozen = True, slots = True)
class DetectorMatch:
    """
    A raw match from a detector before scoring

    The pending boost is added once a context keyword is found.
    """
    rule_id: str
    rule_name: str
    start: int
    end: int
    matched_text: str
    score: float
    context_keywords: list[str] = field(default_factory = list)
    compliance_frameworks: list[str] = field(default_factory = list)
    boost_needs_context: bool = False
    pending_boost: float = 0.0


class Detector(Protocol):
    """
    Protocol for all detection strategies
    """
    def detect(self, text: str) -> list[DetectorMatch]:
        """
        Scan text and return all matches
        """
        ...
