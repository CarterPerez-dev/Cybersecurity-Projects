"""
©AngelaMos | 2026
json_report.py

JSON report with metadata, findings, and counts

This is the only format that can be loaded again. The commands in report.py
build a ScanResult from scan_metadata and findings, so the keys in there
have to be the names of the fields in models.py. total_findings and the
summary are for other readers and are counted anew.

Key exports:
  JsonReporter - generate() returns the report as text

Connects to:
  engine.py - creates the reporter
  base.py - to_json()
  models.py - ScanResult
"""

from dataclasses import asdict
from typing import Any

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters.base import to_json


class JsonReporter:
    """
    Structured JSON report with metadata and summary
    """
    def generate(self, result: ScanResult) -> str:
        """
        Generate JSON report as a formatted string
        """
        return to_json(_build_report(result))


def _build_report(
    result: ScanResult,
) -> dict[str,
          Any]:
    """
    Build the complete report structure
    """
    return {
        "scan_metadata": _build_metadata(result),
        "findings": [_serialize_finding(f) for f in result.findings],
        "summary": _build_summary(result),
    }


def _build_metadata(
    result: ScanResult,
) -> dict[str,
          Any]:
    """
    Build scan metadata section
    """
    return {
        "scan_id":
        result.scan_id,
        "tool_version":
        result.tool_version,
        "scan_started_at": (result.scan_started_at.isoformat()),
        "scan_completed_at":
        (result.scan_completed_at.isoformat() if result.scan_completed_at else None),
        "targets_scanned":
        result.targets_scanned,
        "total_findings":
        len(result.findings),
        "errors":
        result.errors,
    }


def _serialize_finding(
    finding: Any,
) -> dict[str,
          Any]:
    """
    Serialize a single finding to dict
    """
    return {
        "finding_id": finding.finding_id,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "severity": finding.severity,
        "confidence": round(finding.confidence,
                            4),
        "location": asdict(finding.location),
        "redacted_snippet": (finding.redacted_snippet),
        "compliance_frameworks": (finding.compliance_frameworks),
        "remediation": finding.remediation,
        "detected_at": (finding.detected_at.isoformat()),
    }


def _build_summary(
    result: ScanResult,
) -> dict[str,
          Any]:
    """
    Build summary statistics section
    """
    return {
        "by_severity": result.findings_by_severity,
        "by_rule": result.findings_by_rule,
        "by_framework": result.findings_by_framework,
    }
