"""
©AngelaMos | 2026
scoring.py

Turns the matches of a text into the findings of a report

All three scanners use it, so a setting like min_confidence means the same
for files, databases, and captures. matches_to_findings() takes all
matches of a text at once, because each has to be hidden in the snippets
of the others. It drops what the settings rule out and adds line,
severity, frameworks, advice, and snippet to the rest.

Key exports:
  matches_to_findings() - findings for the matches of one text
  ReportPolicy - settings that decide what is reported and shown
  LineIndex - line and column of a position in a text

Connects to:
  compliance.py, redaction.py - what a finding says and what it shows
  pattern.py - join_groups() compares the values of two mail versions
  config.py - ReportPolicy.from_config() reads the settings
  file_scanner.py, db_scanner.py, network_scanner.py - call it for each text
"""

import re
from bisect import bisect_left
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Self

from dlp_scanner.compliance import (
    get_frameworks_for_rule,
    get_remediation_for_rule,
    score_to_severity,
)
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import (
    SEVERITY_ORDER,
    RedactionStyle,
    Severity,
)
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.detectors.pattern import join_groups
from dlp_scanner.models import Finding, Location
from dlp_scanner.redaction import Redactor


EMAIL_RULE_ID: str = "PII_EMAIL"
SURROUNDING_MARKS: str = "._-"
LINE_BREAK = re.compile("\n")


@dataclass(frozen = True, slots = True)
class ReportPolicy:
    """
    Settings that decide which findings are reported and what they show
    """
    redaction_style: RedactionStyle
    min_confidence: float
    severity_threshold: Severity
    frameworks: frozenset[str]
    allowed_domains: tuple[str, ...]

    @classmethod
    def from_config(cls, config: ScanConfig) -> Self:
        """
        Collect the reporting settings of a loaded configuration
        """
        return cls(
            redaction_style = config.output.redaction_style,
            min_confidence = config.detection.min_confidence,
            severity_threshold = config.detection.severity_threshold,
            frameworks = frozenset(config.compliance.frameworks),
            allowed_domains = tuple(
                f".{domain.lower()}" for domain in config.detection.allowlists.domains
            ),
        )

    def reports(self, confidence: float, severity: Severity) -> bool:
        """
        Check a finding against the confidence and severity floors
        """
        return (
            confidence >= self.min_confidence
            and SEVERITY_ORDER[severity] <= SEVERITY_ORDER[self.severity_threshold]
        )

    def is_allowlisted(self, match: DetectorMatch) -> bool:
        """
        Check for an email address at an allowlisted domain or below one
        """
        if match.rule_id != EMAIL_RULE_ID:
            return False
        domain = match.matched_text.rpartition("@")[2].lower()
        return f".{domain}".endswith(self.allowed_domains)

    def select(self, matches: Iterable[DetectorMatch]) -> list[DetectorMatch]:
        """
        Pick the matches that are reported
        """
        return [
            match for match in matches if not self.is_allowlisted(match)
            and self.reports(match.score, score_to_severity(match.score))
        ]


class LineIndex:
    """
    Tells the line and column of any position in one text

    The location of the text is that of its first character. A location
    without a line stays as it is, and so does one without a column, for text
    that is not laid out like the file
    """
    def __init__(self, text: str, start: Location) -> None:
        self._start = start
        self._line_breaks = (
            []
            if start.line is None else [m.start() for m in LINE_BREAK.finditer(text)]
        )

    def locate(self, position: int) -> Location:
        """
        Move the location of the text to a position in it
        """
        if self._start.line is None:
            return self._start

        passed = bisect_left(self._line_breaks, position)
        line_start = self._line_breaks[passed - 1] + 1 if passed else 0
        column = None if self._start.column is None else position - line_start + 1
        return replace(self._start, line = self._start.line + passed, column = column)


def matches_to_findings(
    matches: Sequence[DetectorMatch],
    text: str,
    location: Location,
    policy: ReportPolicy,
    other_versions: Sequence[DetectorMatch] = (),
) -> list[Finding]:
    """
    Convert the detector matches of one text into the findings to report

    Every match is hidden from the snippets of the others, including the
    matches that are not reported themselves. A value that is reported from
    another version of the text is not reported again
    """
    reported = policy.select(matches)
    if other_versions:
        known = set(map(_spell_value, policy.select(other_versions)))
        reported = [match for match in reported if _spell_value(match) not in known]
    if not reported:
        return []

    redactor = Redactor(
        text,
        [(match.start,
          match.end) for match in matches],
        policy.redaction_style,
    )
    lines = LineIndex(text, location)
    return [
        Finding(
            rule_id = match.rule_id,
            rule_name = match.rule_name,
            severity = score_to_severity(match.score),
            confidence = match.score,
            location = lines.locate(match.start),
            redacted_snippet = redactor.snippet(match.start,
                                                match.end),
            compliance_frameworks = _frameworks(match,
                                                policy),
            remediation = get_remediation_for_rule(match.rule_id),
        ) for match in reported
    ]


def _spell_value(match: DetectorMatch) -> str:
    """
    Spell a value the same way in all versions of a text

    A token can end with the dot of a sentence, or be between marks like _this_
    """
    return join_groups(match.matched_text.strip(SURROUNDING_MARKS))


def _frameworks(match: DetectorMatch, policy: ReportPolicy) -> list[str]:
    """
    List the configured frameworks that cover a match
    """
    covering = {
        *get_frameworks_for_rule(match.rule_id),
        *match.compliance_frameworks,
    }
    return sorted(covering & policy.frameworks)
