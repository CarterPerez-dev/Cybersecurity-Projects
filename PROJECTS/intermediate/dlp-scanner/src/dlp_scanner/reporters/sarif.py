"""
©AngelaMos | 2026
sarif.py

SARIF 2.1.0 report for code scanning in CI

Critical and high findings become errors, medium ones warnings, and low
ones notes. What SARIF has no field for, such as the page, sheet, table,
or packet of a finding, goes into logicalLocations. The invocation lists
the errors of the scan, because a scan that failed would otherwise look
like one that found nothing.

Key exports:
  SarifReporter - generate() returns the report as text

Connects to:
  engine.py - creates the reporter
  base.py, constants.py - to_json() and SARIF_SEVERITY_MAP
  models.py - Finding and ScanResult
"""

from typing import Any

from dlp_scanner.constants import SARIF_SEVERITY_MAP
from dlp_scanner.models import Finding, ScanResult
from dlp_scanner.reporters.base import to_json


SARIF_SCHEMA: str = (
    "https://raw.githubusercontent.com/"
    "oasis-tcs/sarif-spec/main/sarif-2.1/"
    "schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION: str = "2.1.0"
COLUMN_KIND: str = "unicodeCodePoints"
TOOL_NAME: str = "dlp-scanner"


class SarifReporter:
    """
    SARIF 2.1.0 output for CI/CD integration
    """
    def generate(self, result: ScanResult) -> str:
        """
        Generate SARIF 2.1.0 report as JSON string
        """
        return to_json(_build_sarif(result))


def _build_sarif(
    result: ScanResult,
) -> dict[str,
          Any]:
    """
    Build complete SARIF document
    """
    rules = _collect_rules(result.findings)
    results = [_build_result(f, rules) for f in result.findings]

    return {
        "$schema":
        SARIF_SCHEMA,
        "version":
        SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": (result.tool_version),
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [_build_invocation(result)],
                "columnKind": COLUMN_KIND,
                "results": results,
            }
        ],
    }


def _build_invocation(result: ScanResult) -> dict[str, Any]:
    """
    Tell whether the scan had errors, and list them

    Without this, a scan that failed looks like one that found nothing
    """
    return {
        "executionSuccessful":
        not result.errors,
        "toolExecutionNotifications":
        [{
            "level": "error",
            "message": {
                "text": error
            },
        } for error in result.errors],
    }


def _collect_rules(
    findings: list[Finding],
) -> dict[str,
          dict[str,
               Any]]:
    """
    Collect unique rules from findings
    """
    rules: dict[str, dict[str, Any]] = {}

    for finding in findings:
        if finding.rule_id in rules:
            continue

        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.rule_name,
            "shortDescription": {
                "text": finding.rule_name,
            },
            "properties": {
                "compliance_frameworks": (finding.compliance_frameworks),
            },
        }

    return rules


def _build_result(
    finding: Finding,
    rules: dict[str,
                dict[str,
                     Any]],
) -> dict[str,
          Any]:
    """
    Build a single SARIF result entry
    """
    level = SARIF_SEVERITY_MAP.get(finding.severity, "note")

    location = _build_location(finding)

    return {
        "ruleId": finding.rule_id,
        "ruleIndex": list(rules.keys()).index(finding.rule_id),
        "level": level,
        "message": {
            "text": (
                f"{finding.rule_name} detected "
                f"with {finding.confidence:.0%} "
                f"confidence"
            ),
        },
        "locations": [location],
        "properties": {
            "confidence": round(finding.confidence,
                                4),
            "redactedSnippet": (finding.redacted_snippet),
            "complianceFrameworks": (finding.compliance_frameworks),
            "remediation": finding.remediation,
        },
    }


def _build_location(
    finding: Finding,
) -> dict[str,
          Any]:
    """
    Build SARIF location from finding
    """
    loc = finding.location

    physical: dict[str,
                   Any] = {
                       "artifactLocation": {
                           "uri": loc.uri
                       },
                   }

    region: dict[str, Any] = {}
    if loc.line is not None:
        region["startLine"] = loc.line
    if loc.column is not None:
        region["startColumn"] = loc.column
    if region:
        physical["region"] = region

    result: dict[str,
                 Any] = {
                     "physicalLocation": physical,
                 }

    if loc.details:
        result["logicalLocations"] = [
            {
                "name": name,
                "kind": kind,
            } for kind, name in loc.details
        ]

    return result
