"""
©AngelaMos | 2026
test_log.py

Tests for what ends up in the log

Libraries can log the data that is being scanned, in the traceback of an
error or in a debug message, and none of it may get through. File names
come from the scanned data as well, so escape sequences in them have to be
spelled out.

Tests:
  configure_logging() - errors and debug messages of libraries
  dlp-scan file - escape sequences in the name of a file

Connects to:
  log.py - configure_logging()
  cli.py - app
"""

import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.log import configure_logging


SSN = "456-78-9012"


@pytest.mark.parametrize("json_output", [False, True])
def test_errors_logged_by_libraries_do_not_quote_scanned_data(
    capsys: pytest.CaptureFixture[str],
    json_output: bool,
) -> None:
    configure_logging(json_output = json_output, log_file = "scan.log")
    attachment = f"ssn {SSN}"
    try:
        int(attachment)
    except ValueError:
        logging.getLogger("library").exception("cannot read attachment")

    for written in (capsys.readouterr().err, Path("scan.log").read_text()):
        assert "cannot read attachment" in written
        assert SSN not in written


def test_data_that_libraries_log_for_debugging_is_not_shown(
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("DEBUG")
    logging.getLogger("dlp_scanner.engine").debug("own message")
    logging.getLogger("pymongo.command").debug("reply: %s", {"ssn": SSN})
    logging.getLogger("pymongo.command").warning("slow reply")
    written = capsys.readouterr().err
    assert "own message" in written
    assert "slow reply" in written
    assert SSN not in written


@pytest.mark.parametrize("name", ["\x1b]0;owned\x07.docx", "a \x1b[2J.docx"])
def test_control_characters_in_file_names_are_spelled_out(
    tmp_path: Path,
    name: str,
) -> None:
    Path(".dlp-scanner.yml").write_text("output:\n  color: false\n")
    (tmp_path / name).write_bytes(b"not a document")
    result = CliRunner().invoke(app, ["file", str(tmp_path), "-f", "csv"])
    assert r"\x1b" in result.stderr
    assert "\x1b" not in result.stderr
