"""
©AngelaMos | 2026
csv_report.py

CSV report with one row for each finding

The report is meant for spreadsheets, and those run a cell that starts
like a formula. Whoever wrote a scanned file also chose its name and its
text, so such a cell gets a single quote in front. A CSV file has no
place for the errors of a scan. Those are logged to stderr, unless the
log level is above WARNING.

Key exports:
  CsvReporter - generate() returns the report as text
  CSV_COLUMNS - names of the columns in their order

Connects to:
  engine.py - creates the reporter
  base.py - encodable()
  models.py - ScanResult
"""

import csv
import io

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters.base import encodable


CSV_COLUMNS: list[str] = [
    "finding_id",
    "scan_date",
    "severity",
    "confidence",
    "rule_id",
    "rule_name",
    "source_type",
    "uri",
    "line",
    "column",
    "table_name",
    "redacted_snippet",
    "compliance_frameworks",
    "remediation",
    "column_name",
    "sheet_name",
    "page",
    "packet",
    "flow",
]

FULL_WIDTH_SIGNS: str = "\uff1d\uff0b\uff0d\uff20"
FORMULA_STARTS: tuple[str, ...] = tuple(f"=+-@\t\r\n{FULL_WIDTH_SIGNS}")


class CsvReporter:
    """
    CSV export for compliance team consumption
    """
    def generate(self, result: ScanResult) -> str:
        """
        Generate CSV report as a string
        """
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(CSV_COLUMNS)

        for finding in result.findings:
            frameworks = ";".join(finding.compliance_frameworks)
            cells = encodable(
                [
                    finding.finding_id,
                    finding.detected_at.isoformat(),
                    finding.severity,
                    f"{finding.confidence:.4f}",
                    finding.rule_id,
                    finding.rule_name,
                    finding.location.source_type,
                    finding.location.uri,
                    finding.location.line,
                    finding.location.column,
                    finding.location.table_name,
                    finding.redacted_snippet,
                    frameworks,
                    finding.remediation,
                    finding.location.column_name,
                    finding.location.sheet_name,
                    finding.location.page,
                    finding.location.packet,
                    finding.location.flow,
                ]
            )
            writer.writerow([_quote_formula(cell) for cell in cells])

        return output.getvalue()


def _quote_formula(cell: str | int | None) -> str | int | None:
    """
    Put a quote in front of text that a spreadsheet would run as a formula

    Whoever wrote a scanned file also chose its name and what a snippet of it
    says. With the quote in front, a spreadsheet only shows the text
    """
    if isinstance(cell, str) and cell.startswith(FORMULA_STARTS):
        return f"'{cell}"
    return cell
