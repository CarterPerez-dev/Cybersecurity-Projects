"""
©AngelaMos | 2026
test_console.py

Tests for the console report

Tables are drawn at several widths and read back cell by cell, because a
narrow terminal must not drop a column. Markup, control characters, and
line breaks in scanned text have to come out as harmless text.

Tests:
  ConsoleReporter - display() and generate()

Connects to:
  console.py - ConsoleReporter
  models.py - Finding, Location, and ScanResult to report on
"""

import io

import pytest
from rich.console import Console

from dlp_scanner.models import Finding, Location, ScanResult
from dlp_scanner.reporters.console import ConsoleReporter


SNIPPET = "...me: Jane Doe | ssn: *******9012 | city: Berlin"


def _finding(uri: str = "a.txt", snippet: str = SNIPPET, **details: object) -> Finding:
    """
    Build a critical finding at a place
    """
    return Finding(
        rule_id = "PII_SSN",
        rule_name = "US Social Security Number",
        severity = "critical",
        confidence = 0.97,
        location = Location(source_type = "file",
                            uri = uri,
                            **details),
        redacted_snippet = snippet,
        compliance_frameworks = ["GDPR",
                                 "HIPAA"],
    )


def _display(result: ScanResult, width: int = 200) -> str:
    """
    Draw a report the way a terminal of the given width shows it
    """
    output = io.StringIO()
    console = Console(
        file = output,
        width = width,
        force_terminal = False,
        color_system = None,
    )
    ConsoleReporter(console).display(result)
    return output.getvalue()


def _cells(report: str) -> list[list[str]]:
    """
    Read the rows of a drawn table, joining cells that were folded
    """
    rows: list[list[str]] = [[]]
    for line in report.splitlines():
        if line.startswith("├"):
            rows.append([])
        elif line.startswith("│"):
            parts = [part.strip() for part in line.strip("│").split("│")]
            rows[-1] = [
                before + part for before, part in zip(
                    rows[-1] or [""] * len(parts),
                    parts,
                    strict = True,)
            ]
    return rows


class TestTable:
    @pytest.mark.parametrize("width", [40, 60, 80, 100, 120, 200])
    def test_every_column_can_be_read(self, width: int) -> None:
        paths = [
            f"/srv/share/data/employees/{year}-payroll.txt" for year in (2024, 2025)
        ]
        findings = [_finding(path, snippet = "ssn:*******9012") for path in paths]
        report = _display(ScanResult(findings = findings), width)
        assert max(len(line) for line in report.splitlines()) <= width
        for path, cells in zip(paths, _cells(report), strict = True):
            assert cells[0] == "CRITICAL"
            assert cells[1].replace(" ", "") == "USSocialSecurityNumber"
            assert cells[2] == path
            assert cells[3] == "97%"
            assert cells[4] == "ssn:*******9012"
            assert cells[5] == "GDPRHIPAA"

    def test_details_of_the_place_are_shown(self) -> None:
        finding = _finding(
            "postgres://h/shop",
            table_name = "hr.staff",
            column_name = "legacy_ref",
        )
        report = _display(ScanResult(findings = [finding]))
        assert "hr.staff" in report
        assert "legacy_ref" in report


class TestUntrustedText:
    @pytest.mark.parametrize(
        "text",
        [
            "reply [/quote] ssn",
            "in [/10.1.2.3:52344] 12ms",
            "[red]stop[/red]",
            "[bold",
        ],
    )
    def test_markup_in_scanned_text_is_shown_as_it_is(self, text: str) -> None:
        finding = _finding(uri = f"{text}/a.txt", snippet = text, table_name = text)
        result = ScanResult(findings = [finding], errors = [f"Not scanned: {text}"])
        report = _display(result)
        assert report.count(text) == 4

    @pytest.mark.parametrize(
        ("control",
         "shown"),
        [
            ("\x1b]0;owned\x07",
             r"\x1b]0;owned\x07"),
            ("\x9b2J",
             r"\x9b2J"),
            ("\r",
             r"\r"),
            ("\x00",
             r"\x00"),
            ("\u202e",
             r"\u202e"),
        ],
    )
    def test_control_characters_are_spelled_out(self, control: str, shown: str) -> None:
        finding = _finding(uri = f"{control}.txt", snippet = f"a{control}b")
        result = ScanResult(findings = [finding], errors = [f"Not scanned: {control}"])
        for report in (_display(result), ConsoleReporter().generate(result)):
            assert control not in report
            assert report.count(shown) == 3

    def test_line_break_cannot_fake_a_line(self) -> None:
        fake = "\n[CRITICAL] Forged | x.txt"
        finding = _finding(uri = f"a{fake}", snippet = f"b{fake}")
        result = ScanResult(findings = [finding], errors = [f"Not scanned: c{fake}"])
        for report in (_display(result), ConsoleReporter().generate(result)):
            assert report.count("Forged") == 3
            assert "\n[CRITICAL] Forged" not in report


class TestVerdict:
    def test_scan_without_findings_or_errors_is_clean(self) -> None:
        for report in (
                _display(ScanResult(targets_scanned = 3)),
                ConsoleReporter().generate(ScanResult(targets_scanned = 3)),
        ):
            assert "clean" in report
            assert "3 targets" in report

    def test_scan_with_errors_is_not_called_clean(self) -> None:
        result = ScanResult(errors = ["Target not found: /no/such/path"])
        for report in (_display(result), ConsoleReporter().generate(result)):
            assert "clean" not in report
            assert "No findings detected" not in report
            assert "incomplete" in report
            assert "Target not found: /no/such/path" in report

    def test_every_error_is_listed_below_the_findings(self) -> None:
        errors = [f"Not fully scanned: {name}.pdf (damaged)" for name in "abc"]
        result = ScanResult(findings = [_finding()], errors = errors)
        for report in (_display(result), ConsoleReporter().generate(result)):
            assert "critical: 1" in report
            assert [error for error in errors if error not in report] == []
