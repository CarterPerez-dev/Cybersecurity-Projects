"""
©AngelaMos | 2026
test_failed_scans.py

Tests that a failed scan does not pass for a clean one

FAILURES names targets that cannot be scanned at all, and one folder has a
corrupt file in it. The exit code has to be 1, and the reason has to be on
stderr and in the report. Only a CSV report leaves it out, because it has
no place for errors.

Tests:
  Scans - that fail completely or in part, in every format
  dlp-scan report - saved reports keep the reason

Connects to:
  cli.py - app
  constants.py - OutputFormat
"""

import csv
import io
import json
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from typer.testing import CliRunner, Result

from dlp_scanner.cli import app
from dlp_scanner.constants import OutputFormat


SSN = "456-78-9012"
MACHINE_FORMATS: list[OutputFormat] = ["json", "sarif", "csv"]
FAILURES = {
    "missing folder": (("file",
                        "/no/such/path"),
                       "Target not found: /no/such/path"),
    "missing capture": (("network",
                         "/no/such.pcap"),
                        "not found: /no/such.pcap"),
    "unknown database": (("db",
                          "ftp://x/y"),
                         "Unsupported database scheme: ftp"),
    "no database name": (("db",
                          "mongodb://h"),
                         "does not name a database"),
    "missing SQLite file": (("db",
                             "sqlite:///no/such.db"),
                            "/no/such.db"),
    "server down": (("db",
                     "postgres://u:p@h/shop"),
                    "connection refused"),
}


@pytest.fixture(autouse = True)
def server_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Refuse every connection to PostgreSQL
    """
    async def refuse(*_: Any, **__: Any) -> None:
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(asyncpg, "connect", refuse)


@pytest.fixture
def partly_unreadable(tmp_path: Path) -> Path:
    """
    Provide a folder with a readable file, a corrupt one and an odd name
    """
    (tmp_path / "staff.txt").write_text(f"ssn {SSN}\n")
    (tmp_path / "[red]broken.docx").write_bytes(b"not a document")
    return tmp_path


def _run(*arguments: object) -> Result:
    """
    Run the scanner on the command line
    """
    return CliRunner().invoke(app, [str(argument) for argument in arguments])


def _invocation(report: str) -> dict[str, Any]:
    """
    Read how a SARIF report says the scan went
    """
    invocation: dict[str, Any] = json.loads(report)["runs"][0]["invocations"][0]
    return invocation


class TestScanThatFailsCompletely:
    @pytest.mark.parametrize("failure", FAILURES)
    def test_console_report_says_why(self, failure: str) -> None:
        command, reason = FAILURES[failure]
        result = _run(*command)
        assert result.exit_code == 1
        assert reason in result.stdout
        assert "clean" not in result.stdout
        assert "No findings" not in result.stdout

    @pytest.mark.parametrize("output_format", MACHINE_FORMATS)
    @pytest.mark.parametrize("failure", FAILURES)
    def test_reason_is_on_stderr_beside_a_machine_readable_report(
        self,
        failure: str,
        output_format: OutputFormat,
    ) -> None:
        command, reason = FAILURES[failure]
        result = _run(*command, "-f", output_format)
        assert result.exit_code == 1
        assert reason in result.stderr
        if output_format == "csv":
            assert list(csv.DictReader(io.StringIO(result.stdout))) == []
        else:
            json.loads(result.stdout)

    def test_sarif_tells_a_failed_scan_from_a_clean_one(self, tmp_path: Path) -> None:
        failed = _invocation(_run("file", "/no/such/path", "-f", "sarif").stdout)
        assert failed["executionSuccessful"] is False
        assert [n["message"]["text"] for n in failed["toolExecutionNotifications"]] == [
            "Target not found: /no/such/path"
        ]

        (tmp_path / "a.txt").write_text("nothing here\n")
        clean = _invocation(_run("file", tmp_path, "-f", "sarif").stdout)
        assert clean["executionSuccessful"] is True
        assert clean["toolExecutionNotifications"] == []


class TestScanThatFailsInPart:
    @pytest.mark.parametrize("output_format", ["console", *MACHINE_FORMATS])
    def test_reason_is_shown_once_per_stream(
        self,
        partly_unreadable: Path,
        output_format: OutputFormat,
    ) -> None:
        result = _run("file", partly_unreadable, "-f", output_format)
        assert result.exit_code == 1
        assert "Social" in result.stdout
        assert result.stderr.count("broken.docx") == 1
        listed = 0 if output_format == "csv" else 1
        assert result.stdout.replace("\n", "").count("broken.docx") == listed

    @pytest.mark.parametrize("output_format", ["console", "json", "sarif"])
    def test_written_report_holds_the_reason(
        self,
        partly_unreadable: Path,
        tmp_path_factory: pytest.TempPathFactory,
        output_format: OutputFormat,
    ) -> None:
        out = tmp_path_factory.mktemp("reports") / "report"
        result = _run("file", partly_unreadable, "-f", output_format, "-o", out)
        assert "[red]broken.docx" in out.read_text()
        assert "[red]broken.docx" in result.stderr

    def test_reason_is_logged_to_the_log_file(self, partly_unreadable: Path) -> None:
        Path(".dlp-scanner.yml").write_text("logging:\n  log_file: scan.log\n")
        _run("file", partly_unreadable, "-f", "json")
        assert "broken.docx" in Path("scan.log").read_text()


class TestSavedReportOfAFailedScan:
    @pytest.fixture
    def saved(self, partly_unreadable: Path) -> str:
        """
        Provide the JSON report of a scan that could not read everything
        """
        _run("file", partly_unreadable, "-f", "json", "-o", "saved.json")
        return "saved.json"

    def test_summary_lists_the_reason(self, saved: str) -> None:
        result = _run("report", "summary", saved)
        assert "[red]broken.docx" in result.stdout.replace("\n", "")

    def test_conversion_keeps_the_reason(self, saved: str) -> None:
        converted = _run("report", "convert", saved, "-f", "sarif")
        notifications = _invocation(converted.stdout)["toolExecutionNotifications"]
        assert "broken.docx" in notifications[0]["message"]["text"]

    def test_conversion_to_csv_prints_the_reason(self, saved: str) -> None:
        result = _run("report", "convert", saved, "-f", "csv")
        assert result.exit_code == 0
        assert "broken.docx" in result.stderr
        assert "broken.docx" not in result.stdout
