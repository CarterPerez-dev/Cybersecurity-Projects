"""
©AngelaMos | 2026
test_csv_report.py

Tests for the CSV report

They check the columns and the row of a finding, and that text from a
scanned file never starts a cell in a way that a spreadsheet would run as
a formula. One of them scans a real file with such text in it.

Tests:
  CsvReporter - columns, rows, and the quote in front of formulas

Connects to:
  csv_report.py - CsvReporter and CSV_COLUMNS
  engine.py, config.py - ScanEngine and ScanConfig for the real scan
  models.py - Finding, Location, and ScanResult to report on
"""

import csv
import io
from pathlib import Path

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.engine import ScanEngine
from dlp_scanner.models import (
    Finding,
    Location,
    ScanResult,
)
from dlp_scanner.reporters.csv_report import (
    CSV_COLUMNS,
    CsvReporter,
)


@pytest.fixture
def result_with_findings() -> ScanResult:
    """
    Provide a ScanResult with test findings
    """
    result = ScanResult(targets_scanned = 1)
    result.findings = [
        Finding(
            rule_id = "PII_SSN",
            rule_name = "US Social Security Number",
            severity = "critical",
            confidence = 0.95,
            location = Location(
                source_type = "file",
                uri = "data.csv",
                line = 5,
            ),
            redacted_snippet = "***-**-6789",
            compliance_frameworks = [
                "HIPAA",
                "CCPA",
            ],
            remediation = "Encrypt data",
        ),
    ]
    return result


class TestCsvReporter:
    def test_generates_valid_csv(self, result_with_findings: ScanResult) -> None:
        reporter = CsvReporter()
        output = reporter.generate(result_with_findings)
        reader = csv.reader(io.StringIO(output))
        rows = list(reader)
        assert len(rows) == 2

    def test_header_matches_columns(self, result_with_findings: ScanResult) -> None:
        reporter = CsvReporter()
        output = reporter.generate(result_with_findings)
        reader = csv.reader(io.StringIO(output))
        header = next(reader)
        assert header == CSV_COLUMNS

    def test_finding_row_data(self, result_with_findings: ScanResult) -> None:
        reporter = CsvReporter()
        output = reporter.generate(result_with_findings)
        reader = csv.reader(io.StringIO(output))
        next(reader)
        row = next(reader)
        assert row[2] == "critical"
        assert row[4] == "PII_SSN"
        assert row[7] == "data.csv"
        assert "HIPAA" in row[12]
        assert "CCPA" in row[12]

    def test_empty_result(self) -> None:
        reporter = CsvReporter()
        result = ScanResult()
        output = reporter.generate(result)
        reader = csv.reader(io.StringIO(output))
        rows = list(reader)
        assert len(rows) == 1

    def test_frameworks_semicolon_separated(
        self,
        result_with_findings: ScanResult
    ) -> None:
        reporter = CsvReporter()
        output = reporter.generate(result_with_findings)
        reader = csv.reader(io.StringIO(output))
        next(reader)
        row = next(reader)
        assert row[12] == "HIPAA;CCPA"


class TestCellsAreNotFormulas:
    @staticmethod
    def _row(text: str) -> dict[str, str]:
        """
        Write a finding with the same text in every field the scan fills in
        """
        location = Location(
            source_type = "file",
            uri = text,
            sheet_name = text,
            table_name = text,
            column_name = text,
        )
        finding = Finding(location = location, redacted_snippet = text)
        report = CsvReporter().generate(ScanResult(findings = [finding]))
        return next(csv.DictReader(io.StringIO(report, newline = "")))

    @pytest.mark.parametrize(
        "start",
        ["=",
         "+",
         "-",
         "@",
         "\t",
         "\r",
         "\n",
         "\uff1d",
         "\uff0b",
         "\uff0d",
         "\uff20"],
    )
    def test_text_that_a_spreadsheet_would_run_gets_a_quote(self, start: str) -> None:
        text = f"{start}cmd|'/C calc'!A0"
        row = self._row(text)
        for column in (
                "uri",
                "sheet_name",
                "table_name",
                "column_name",
                "redacted_snippet",
        ):
            assert row[column] == f"'{text}"

    @pytest.mark.parametrize("text", ["data.csv", "a=b", "/srv/-x", "...ssn: *", "'"])
    def test_other_text_stays_as_it_is(self, text: str) -> None:
        assert self._row(text)["uri"] == text

    def test_formula_in_a_scanned_file(self, tmp_path: Path) -> None:
        path = tmp_path / "payload.txt"
        path.write_text("=cmd|'/C calc'!A0&\"456-78-9012\"\n")
        result = ScanEngine(ScanConfig()).scan_files(str(path))
        report = CsvReporter().generate(result)
        row = next(csv.DictReader(io.StringIO(report, newline = "")))
        assert row["redacted_snippet"].startswith("'=")
