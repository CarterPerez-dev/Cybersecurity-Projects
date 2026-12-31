"""
©AngelaMos | 2026
pattern.py

Regex matching with checksums and an allowlist

Runs every rule over a text. A match that fails the validator of its rule
is dropped. One that passes gets a higher score, at once or when
context.py finds a keyword. Allowlisted values are compared in one
spelling, so 123456789 also stands for 123-45-6789. An allowlist in the
config replaces KNOWN_TEST_VALUES and does not add to it. If it is empty,
these values stay suppressed.

Key exports:
  PatternDetector - matches a list of rules against a text
  join_groups() - one spelling for a number that is written in groups

Connects to:
  registry.py - passes the enabled rules and the allowlist
  scoring.py - compares values with join_groups()
  base.py, constants.py - rules and matches, CHECKSUM_BOOST
"""

import re

from dlp_scanner.constants import CHECKSUM_BOOST, KNOWN_TEST_VALUES
from dlp_scanner.detectors.base import (
    DetectionRule,
    DetectorMatch,
)


VALUE_GROUP: str = "value"
GROUP_SEPARATOR = re.compile(r"[\s().+-]")
NUMBER = re.compile(r"[A-Z0-9]+")
US_PHONE = re.compile(r"1(?P<number>[2-9]\d{2}[2-9]\d{6})")
IP_ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class PatternDetector:
    """
    Detects sensitive data using regex patterns with optional
    checksum validation
    """
    def __init__(
        self,
        rules: list[DetectionRule],
        allowlist_values: frozenset[str] | None = None,
    ) -> None:
        self._rules = rules
        self._allowlist = frozenset(
            map(join_groups,
                allowlist_values or KNOWN_TEST_VALUES)
        )

    def detect(self, text: str) -> list[DetectorMatch]:
        """
        Scan text against all registered patterns
        """
        matches: list[DetectorMatch] = []

        for rule in self._rules:
            group = VALUE_GROUP if VALUE_GROUP in rule.pattern.groupindex else 0

            for m in rule.pattern.finditer(text):
                matched_text = m.group(group)

                if self._is_allowlisted(matched_text):
                    continue

                score = rule.base_score
                pending_boost = 0.0

                if rule.validator is not None:
                    if not rule.validator(matched_text):
                        continue
                    if rule.boost_needs_context:
                        pending_boost = CHECKSUM_BOOST
                    else:
                        score = min(1.0, score + CHECKSUM_BOOST)

                matches.append(
                    DetectorMatch(
                        rule_id = rule.rule_id,
                        rule_name = rule.rule_name,
                        start = m.start(group),
                        end = m.end(group),
                        matched_text = matched_text,
                        score = score,
                        context_keywords = rule.context_keywords,
                        compliance_frameworks = rule.compliance_frameworks,
                        boost_needs_context = rule.boost_needs_context,
                        pending_boost = pending_boost,
                    )
                )

        return matches

    def _is_allowlisted(self, value: str) -> bool:
        """
        Check if a matched value is in the allowlist
        """
        return join_groups(value) in self._allowlist


def join_groups(value: str) -> str:
    """
    Write a number in one piece, so that all of its spellings compare equal

    Some numbers, such as IBANs, contain capitals. The country code of a US
    phone number is left out, since most people do not write it. The dots of
    an IP address stay, because they tell 192.168.1.10 from 192.168.11.0
    """
    value = value.strip()
    joined = GROUP_SEPARATOR.sub("", value)
    if IP_ADDRESS.fullmatch(value) or not NUMBER.fullmatch(joined):
        return value
    phone = US_PHONE.fullmatch(joined)
    return phone["number"] if phone else joined
