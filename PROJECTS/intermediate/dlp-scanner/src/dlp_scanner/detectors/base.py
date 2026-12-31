"""
©AngelaMos | 2026
base.py

Types that the rules and the detectors share

A DetectionRule says what to look for. A DetectorMatch says what was
found, where, and with what score, and context.py replaces it with a copy
when that score goes up. The Detector protocol describes detect() for
text. Nothing imports it, and EntropyDetector does not fit it, because
that one reads bytes.

Key exports:
  DetectionRule - pattern, base score, keywords, and validator
  DetectorMatch - matched text with its position and score
  Detector - protocol for detectors that read text

Connects to:
  credentials.py, financial.py, health.py, pii.py - lists of DetectionRule
  pattern.py, entropy.py - create a DetectorMatch
  context.py, scoring.py - raise its score, then turn it into a finding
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
    not lift it over the default reporting threshold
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
    A match from a detector with the score it has so far

    The pending boost is added once a context keyword is found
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
    Protocol for detection strategies that work on text
    """
    def detect(self, text: str) -> list[DetectorMatch]:
        """
        Scan text and return all matches
        """
        ...
