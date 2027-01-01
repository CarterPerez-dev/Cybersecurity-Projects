"""
©AngelaMos | 2026
test_report_leaks.py

Tests that reports do not show what was found

Most of the files have one secret beside another, such as an SSN beside a
card number or a password behind an email address. With the styles partial
and full, a report must not show any of them as a whole. With none it has
to, so the snippets do reach the neighbors.

Tests:
  partial, full - columns, lines, passwords, private keys, and tokens
  none - every value of a table

Connects to:
  engine.py, config.py - ScanEngine and ScanConfig
  constants.py - OutputFormat and RedactionStyle
"""

from pathlib import Path

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import OutputFormat, RedactionStyle
from dlp_scanner.engine import ScanEngine


SSNS = ["234-56-7890", "456-78-9012"]
CARDS = ["4532015112830366", "5425233430109903"]
KEY_BODY = "MHcCAQEEIBkg4LVWM9nuwNSk3yByxZpYRTBnVJk5oAoGCCqGSM49"
SLACK_SECRET = "AbCdEfGhIjKlMnOpQrStUvWx"

FORMATS: list[OutputFormat] = ["json", "sarif", "csv", "console"]
REDACTING_STYLES: list[RedactionStyle] = ["partial", "full"]


def _report(
    path: Path,
    style: RedactionStyle,
    output_format: OutputFormat = "json",
) -> str:
    """
    Scan one file and render the findings
    """
    config = ScanConfig()
    config.output.redaction_style = style
    engine = ScanEngine(config)
    result = engine.scan_files(str(path))
    assert result.findings
    return engine.generate_report(result, output_format)


@pytest.fixture
def payroll(tmp_path: Path) -> Path:
    """
    Provide a CSV with an SSN and a card number side by side on every row
    """
    path = tmp_path / "payroll.csv"
    path.write_text(
        "name,ssn,card\n"
        f"Jane Doe,{SSNS[0]},{CARDS[0]}\n"
        f"John Roe,{SSNS[1]},{CARDS[1]}\n"
    )
    return path


class TestReportsNeverShowRawValues:
    @pytest.mark.parametrize("output_format", FORMATS)
    @pytest.mark.parametrize("style", REDACTING_STYLES)
    def test_values_in_neighboring_columns(
        self,
        payroll: Path,
        style: RedactionStyle,
        output_format: OutputFormat,
    ) -> None:
        report = _report(payroll, style, output_format)
        assert [value for value in SSNS + CARDS if value in report] == []

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    def test_values_on_neighboring_lines(
        self,
        tmp_path: Path,
        style: RedactionStyle,
    ) -> None:
        path = tmp_path / "list.txt"
        path.write_text("".join(f"SSN {ssn}\n" for ssn in SSNS))
        report = _report(path, style)
        assert [ssn for ssn in SSNS if ssn in report] == []

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    @pytest.mark.parametrize("password", ["Winter2026!pass", "correcthorse"])
    def test_password_attached_to_an_email(
        self,
        tmp_path: Path,
        style: RedactionStyle,
        password: str,
    ) -> None:
        path = tmp_path / "combo.txt"
        path.write_text(f"admin@corp.org:{password}\n")
        assert password not in _report(path, style)

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    def test_body_of_a_private_key(self, tmp_path: Path, style: RedactionStyle) -> None:
        path = tmp_path / "key.txt"
        path.write_text(
            f"-----BEGIN EC PRIVATE KEY-----\n{KEY_BODY}\n-----END EC PRIVATE KEY-----\n"
        )
        report = _report(path, style)
        assert KEY_BODY[: 8] not in report
        assert KEY_BODY[-8 :] not in report

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    def test_secret_part_of_a_slack_token(
        self,
        tmp_path: Path,
        style: RedactionStyle,
    ) -> None:
        path = tmp_path / "bot.cfg"
        path.write_text(f"slack = xoxb-{'1' * 12}-{'2' * 13}-{SLACK_SECRET}\n")
        assert SLACK_SECRET[: 10] not in _report(path, style)

    def test_no_redaction_shows_the_value_and_its_neighbors(
        self,
        payroll: Path
    ) -> None:
        report = _report(payroll, "none")
        assert all(value in report for value in SSNS + CARDS)
