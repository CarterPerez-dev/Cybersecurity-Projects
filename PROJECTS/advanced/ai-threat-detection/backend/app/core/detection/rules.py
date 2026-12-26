"""
©AngelaMos | 2026
rules.py

Cold-start rule-based detection engine inspired by
ModSecurity Core Rule Set

RuleEngine.score_request combines three kinds of rules. The
PATTERN_RULES in core/features/patterns look for a payload in
the request (0.55 to 0.95). DOUBLE_ENCODING (0.40) marks an
evasion technique that is not an alert by itself. The
behavioral rules judge the client instead of the request:
SCANNER_UA matches a scanner's user agent, and the
_ThresholdRules fire on windowed features. RATE_ANOMALY needs
more than 300 requests per minute, because a visitor who opens
a few pages made of many files sends over 200. HIGH_ERROR_RATE
needs more than 50% errors over at least 20 requests in 5
minutes. Each behavioral rule scores 0.50, the lowest MEDIUM
score

The final score takes the highest match plus a 0.05 boost per
additional rule, capped at 1.0. RuleResult.behavioral is set
when a behavioral rule matched and no payload did, so that the
dispatcher can raise one alert for a scan or a flood instead
of one per request

Connects to:
  core/features/
    matcher        - matching_rules, request_uri
  core/features/
    patterns       - DOUBLE_ENCODED
  core/features/
    signatures     - is_known_scanner
  core/detection/
    ensemble       - classify_severity
  core/ingestion/
    parsers        - ParsedLogEntry
"""

from dataclasses import dataclass, field
from typing import NamedTuple

from app.core.features.matcher import matching_rules, request_uri
from app.core.features.patterns import DOUBLE_ENCODED
from app.core.features.signatures import is_known_scanner
from app.core.detection.ensemble import classify_severity as _classify_severity
from app.core.ingestion.parsers import ParsedLogEntry


class _ThresholdRule(NamedTuple):
    """
    A threshold-based detection rule applied to a windowed feature,
    once the client has sent enough requests for it to mean something
    """

    name: str
    feature_key: str
    threshold: float
    score: float
    min_requests_5m: int = 0


_BEHAVIORAL_SCORE = 0.50

_THRESHOLD_RULES: list[_ThresholdRule] = [
    _ThresholdRule("RATE_ANOMALY",
                   "req_count_1m",
                   300.0,
                   _BEHAVIORAL_SCORE),
    _ThresholdRule(
        "HIGH_ERROR_RATE",
        "error_rate_5m",
        0.5,
        _BEHAVIORAL_SCORE,
        min_requests_5m = 20,
    ),
]

_DOUBLE_ENCODING_SCORE = 0.40
_BOOST_PER_ADDITIONAL_RULE = 0.05


@dataclass(frozen = True, slots = True)
class RuleResult:
    """
    Output of the rule-based detection engine for a single request.
    """

    threat_score: float
    severity: str
    matched_rules: list[str] = field(default_factory = list)
    component_scores: dict[str, float] = field(default_factory = dict)
    behavioral: bool = False


class RuleEngine:
    """
    Cold-start rule-based detection engine inspired by ModSecurity CRS.
    Scores requests using pattern matching, signature detection,
    and behavioral thresholds from windowed features
    """
    def score_request(
        self,
        features: dict[str,
                       int | float | bool | str],
        entry: ParsedLogEntry,
    ) -> RuleResult:
        """
        Evaluate all rules against a request and return a composite score.
        """
        payloads = [(rule.name, rule.score) for rule in matching_rules(entry)]
        behavior = self._match_behavior(features, entry)

        matched = payloads + behavior
        if DOUBLE_ENCODED.search(request_uri(entry)):
            matched.append(("DOUBLE_ENCODING", _DOUBLE_ENCODING_SCORE))

        if not matched:
            return RuleResult(threat_score = 0.0, severity = "LOW")

        scores = sorted([s for _, s in matched], reverse = True)
        threat_score = min(
            scores[0] + _BOOST_PER_ADDITIONAL_RULE * (len(scores) - 1),
            1.0,
        )

        return RuleResult(
            threat_score = threat_score,
            severity = _classify_severity(threat_score),
            matched_rules = [name for name, _ in matched],
            component_scores = dict(matched),
            behavioral = bool(behavior) and not payloads,
        )

    @staticmethod
    def _match_behavior(
        features: dict[str,
                       int | float | bool | str],
        entry: ParsedLogEntry,
    ) -> list[tuple[str,
                    float]]:
        """
        Rules that judge the client by its name and recent requests
        """
        matched = []
        if is_known_scanner(entry.user_agent):
            matched.append(("SCANNER_UA", _BEHAVIORAL_SCORE))

        requests_5m = float(features.get("req_count_5m", 0))
        for rule in _THRESHOLD_RULES:
            value = float(features.get(rule.feature_key, 0))
            if value > rule.threshold and requests_5m >= rule.min_requests_5m:
                matched.append((rule.name, rule.score))
        return matched
