"""
©AngelaMos | 2026
test_scoring.py

Tests for matches_to_findings()

The matches are made up, so a test can choose their scores. One that scores
too low is not reported, but it has to be hidden in the snippets of the
others. Line numbers are tested in test_finding_locations.py.

Tests:
  matches_to_findings() - the threshold and the compliance frameworks

Connects to:
  scoring.py - matches_to_findings() and ReportPolicy
  config.py - ScanConfig
  base.py, models.py - DetectorMatch, Finding, and Location
"""

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.models import Finding, Location
from dlp_scanner.scoring import ReportPolicy, matches_to_findings


TEXT = "code blue for zero"


def _match(value: str, score: float) -> DetectorMatch:
    """
    Build a match of a rule that only its own framework list describes
    """
    start = TEXT.index(value)
    return DetectorMatch(
        rule_id = "CUSTOM_WORD",
        rule_name = "Custom Word",
        start = start,
        end = start + len(value),
        matched_text = value,
        score = score,
        compliance_frameworks = ["HIPAA",
                                 "GDPR"],
    )


def _findings(config: ScanConfig, *matches: DetectorMatch) -> list[Finding]:
    """
    Convert matches with the reporting settings of a config
    """
    location = Location(source_type = "file", uri = "a.txt")
    return matches_to_findings(
        matches,
        TEXT,
        location,
        ReportPolicy.from_config(config)
    )


class TestMatchesToFindings:
    def test_match_below_the_threshold_is_hidden_but_not_reported(self) -> None:
        findings = _findings(ScanConfig(), _match("zero", 0.5), _match("blue", 0.1))
        snippets = [finding.redacted_snippet for finding in findings]
        assert snippets == ["code **** for ****"]

    def test_frameworks_of_the_rule_itself_are_reported(self) -> None:
        finding = _findings(ScanConfig(), _match("zero", 0.5))[0]
        assert finding.compliance_frameworks == ["GDPR", "HIPAA"]

    def test_frameworks_outside_the_config_are_left_out(self) -> None:
        config = ScanConfig()
        config.compliance.frameworks = ["HIPAA", "PCI_DSS"]
        finding = _findings(config, _match("zero", 0.5))[0]
        assert finding.compliance_frameworks == ["HIPAA"]
