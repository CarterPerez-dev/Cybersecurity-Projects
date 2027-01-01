"""
©AngelaMos | 2026
registry.py

All detection rules, and the steps that a text goes through

ALL_RULES joins the lists of the four rule modules. DetectorRegistry keeps
those that enable_rules and disable_rules let through, matches them
against a text, and has context.py raise the scores. The network scanner
asks is_enabled() for findings of its own, such as DNS tunneling, because
no rule here stands for them.

Key exports:
  DetectorRegistry - detect() and is_enabled()
  ALL_RULES - every rule, a few of them under the same ID

Connects to:
  credentials.py, financial.py, health.py, pii.py - the lists of rules
  pattern.py, context.py - matching, then scoring
  engine.py - builds the registry from the config
  file_scanner.py, db_scanner.py, network_scanner.py - call detect()
"""

import fnmatch

from dlp_scanner.constants import DEFAULT_CONTEXT_WINDOW_TOKENS
from dlp_scanner.detectors.base import (
    DetectionRule,
    DetectorMatch,
)
from dlp_scanner.detectors.context import (
    apply_context_boost,
)
from dlp_scanner.detectors.pattern import PatternDetector
from dlp_scanner.detectors.rules.credentials import (
    CREDENTIAL_RULES,
)
from dlp_scanner.detectors.rules.financial import (
    FINANCIAL_RULES,
)
from dlp_scanner.detectors.rules.health import HEALTH_RULES
from dlp_scanner.detectors.rules.pii import PII_RULES


ALL_RULES: list[DetectionRule] = [
    *PII_RULES,
    *FINANCIAL_RULES,
    *CREDENTIAL_RULES,
    *HEALTH_RULES,
]


class DetectorRegistry:
    """
    Central registry that loads and filters the rules and scores their matches
    """
    def __init__(
        self,
        *,
        enable_patterns: list[str] | None = None,
        disable_patterns: list[str] | None = None,
        allowlist_values: frozenset[str] | None = None,
        context_window_tokens: int = DEFAULT_CONTEXT_WINDOW_TOKENS,
    ) -> None:
        self._enable_patterns = enable_patterns or ["*"]
        self._disable_patterns = disable_patterns or []
        self._pattern_detector = PatternDetector(
            rules = [rule for rule in ALL_RULES if self.is_enabled(rule.rule_id)],
            allowlist_values = allowlist_values,
        )
        self._context_window = context_window_tokens

    def is_enabled(self, rule_id: str) -> bool:
        """
        Check a rule ID against the enable and disable glob patterns
        """
        enabled = any(fnmatch.fnmatch(rule_id, pat) for pat in self._enable_patterns)
        disabled = any(fnmatch.fnmatch(rule_id, pat) for pat in self._disable_patterns)
        return enabled and not disabled

    def detect(self, text: str) -> list[DetectorMatch]:
        """
        Match every enabled rule against text and score the matches
        """
        return apply_context_boost(
            text,
            self._pattern_detector.detect(text),
            window_tokens = self._context_window,
        )

    @property
    def rule_count(self) -> int:
        """
        Return the number of active pattern rules
        """
        return len(self._pattern_detector._rules)
