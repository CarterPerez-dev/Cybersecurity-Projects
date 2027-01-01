"""
©AngelaMos | 2026
test_unencodable_text.py

Tests for text that UTF-8 cannot carry

A file name on Linux can hold any bytes, and a JSON string can hold half of
a surrogate pair. Both have to be escaped before a report is printed or
written, and no finding may be lost over them. Text in other languages has
to stay as it is.

Tests:
  dlp-scan file, dlp-scan report - printed, written, and converted reports
  ScanEngine - such text in names, snippets, and errors

Connects to:
  cli.py - app
  engine.py, console.py - ScanEngine and ConsoleReporter
"""

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import OutputFormat
from dlp_scanner.engine import ScanEngine
from dlp_scanner.models import Finding, Location, ScanResult
from dlp_scanner.reporters.console import ConsoleReporter


LONE_SURROGATE = "\ud83d"
FORMATS: list[OutputFormat] = ["json", "sarif", "csv", "console"]

runner = CliRunner()


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """
    Provide text and a file name that UTF-8 cannot carry
    """
    people = "name,ssn\nAna,456-78-9012\nBob,234-56-7890\n"
    (tmp_path / "people.csv").write_text(people)
    tweet = '{"text": "launch \\ud83d", "ssn": "345-67-8901 \\ud83d"}'
    (tmp_path / "tweet.json").write_text(tweet)
    (tmp_path / os.fsdecode(b"caf\xe9.txt")).write_text("SSN 567-89-0123\n")
    return tmp_path


class TestReportsSurviveUnencodableText:
    @pytest.mark.parametrize("output_format", FORMATS)
    def test_printed_report(self, folder: Path, output_format: OutputFormat) -> None:
        result = runner.invoke(app, ["file", str(folder), "-f", output_format])
        assert result.exception is None
        assert result.exit_code == 0
        assert "PII_SSN" in result.stdout or "(4 findings)" in result.stdout

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_written_report(
        self,
        folder: Path,
        tmp_path_factory: pytest.TempPathFactory,
        output_format: OutputFormat,
    ) -> None:
        out = tmp_path_factory.mktemp("reports") / "report"
        arguments = ["file", str(folder), "-f", output_format, "-o", str(out)]
        assert runner.invoke(app, arguments).exception is None
        assert "people.csv" in out.read_text(encoding = "utf-8")

    def test_every_finding_is_kept_and_its_file_can_be_told_apart(
        self,
        folder: Path,
    ) -> None:
        result = runner.invoke(app, ["file", str(folder), "-f", "json"])
        findings = json.loads(result.stdout)["findings"]
        files = [finding["location"]["uri"] for finding in findings]
        assert len(files) == 4
        assert str(folder / "caf\\udce9.txt") in files

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_every_field_of_a_report(self, output_format: OutputFormat) -> None:
        location = Location(
            source_type = "database",
            uri = LONE_SURROGATE,
            table_name = LONE_SURROGATE,
            column_name = LONE_SURROGATE,
        )
        finding = Finding(
            rule_id = "PII_SSN",
            location = location,
            redacted_snippet = LONE_SURROGATE,
        )
        result = ScanResult(findings = [finding], errors = [LONE_SURROGATE])
        report = ScanEngine(ScanConfig()).generate_report(result, output_format)
        assert report.encode("utf-8")
        ConsoleReporter().display(result)

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_other_languages_stay_readable(self, output_format: OutputFormat) -> None:
        location = Location(source_type = "file", uri = "José/社員.csv")
        result = ScanResult(findings = [Finding(location = location)])
        report = ScanEngine(ScanConfig()).generate_report(result, output_format)
        assert "José/社員.csv" in report

    def test_converted_report_is_written_as_utf8(self, folder: Path) -> None:
        runner.invoke(app, ["file", str(folder), "-f", "json", "-o", "report.json"])
        result = runner.invoke(
            app,
            ["report",
             "convert",
             "report.json",
             "-f",
             "csv",
             "-o",
             "report.csv"],
        )
        assert result.exception is None
        assert "people.csv" in Path("report.csv").read_text(encoding = "utf-8")
