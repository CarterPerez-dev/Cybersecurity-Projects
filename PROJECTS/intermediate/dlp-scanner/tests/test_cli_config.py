"""
©AngelaMos | 2026
test_cli_config.py

Tests for config files, and for the options that win over them

Most of them write a config file, run a scan, and look for the effect in
the report or in the log. The sample .dlp-scanner.yml of the project is
compared with the defaults. Only its allowlists may differ, and a new
setting in config.py has to be added there as well.

Tests:
  Config files - where they are found, what is an error, and empty keys
  Settings - thresholds, allowlists, frameworks, output, and logging

Connects to:
  cli.py - app runs the scans
  config.py, constants.py - load_config(), ScanConfig, KNOWN_TEST_VALUES
"""

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig, load_config
from dlp_scanner.constants import KNOWN_TEST_VALUES


PROJECT_ROOT = Path(__file__).parents[1]
CONFIG_NAME = ".dlp-scanner.yml"
COLOR_CODE = re.compile(r"\x1b\[(?:\d+;)*3\d")

runner = CliRunner()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """
    Provide a folder holding an SSN and an email address
    """
    (tmp_path / "staff.txt").write_text("contact bob@corp.org\nSSN 456-78-9012\n")
    return tmp_path


def _configure(settings: str) -> None:
    """
    Write a config file to the working directory
    """
    Path(CONFIG_NAME).write_text(settings)


def _scan(target: Path, *options: str, before: tuple[str, ...] = ()) -> Result:
    """
    Run a file scan with options after it and global options before it
    """
    return runner.invoke(app, [*before, "file", str(target), *options])


def _findings(result: Result) -> list[dict[str, Any]]:
    """
    Read the findings of a JSON report printed to stdout
    """
    findings: list[dict[str, Any]] = json.loads(result.stdout)["findings"]
    return findings


class TestConfigDiscovery:
    @pytest.mark.parametrize("name", [CONFIG_NAME, ".dlp-scanner.yaml"])
    def test_file_in_the_working_directory_is_used(
        self,
        data_dir: Path,
        name: str,
    ) -> None:
        assert _findings(_scan(data_dir, "-f", "json"))
        Path(name).write_text('detection:\n  disable_rules: ["*"]\n')
        assert _findings(_scan(data_dir, "-f", "json")) == []

    def test_file_in_the_home_directory_is_used(self, data_dir: Path) -> None:
        (Path.home() / CONFIG_NAME).write_text('detection:\n  disable_rules: ["*"]\n')
        assert _findings(_scan(data_dir, "-f", "json")) == []

    def test_config_option_wins_over_the_working_directory(
        self,
        data_dir: Path,
        tmp_path: Path,
    ) -> None:
        _configure('detection:\n  disable_rules: ["*"]\n')
        other = tmp_path / "other.yml"
        other.write_text("output:\n  redaction_style: full\n")
        found = _findings(_scan(data_dir, "-f", "json", before = ("-c", str(other))))
        assert {f["redacted_snippet"] for f in found} == {"[REDACTED]"}

    def test_config_option_can_name_a_pipe(self, data_dir: Path) -> None:
        read_end, write_end = os.pipe()
        os.write(write_end, b"output:\n  redaction_style: full\n")
        os.close(write_end)
        pipe = f"/dev/fd/{read_end}"
        found = _findings(_scan(data_dir, "-f", "json", before = ("-c", pipe)))
        os.close(read_end)
        assert {f["redacted_snippet"] for f in found} == {"[REDACTED]"}

    def test_config_in_use_is_logged(self, data_dir: Path) -> None:
        _configure("output:\n  redaction_style: full\n")
        assert CONFIG_NAME in _scan(data_dir).stderr


class TestConfigErrors:
    @pytest.mark.parametrize(
        ("name",
         "message"),
        [
            (".dlp-scaner.yml",
             "Config file not found: .dlp-scaner.yml"),
            (".",
             "Invalid config file .: [Errno 21] Is a directory"),
        ],
    )
    def test_option_that_names_no_file(
        self,
        data_dir: Path,
        name: str,
        message: str,
    ) -> None:
        result = _scan(data_dir, before = ("-c", name))
        assert result.exit_code == 1
        assert message in result.stderr
        assert result.stdout == ""

    @pytest.mark.parametrize(
        ("content",
         "named"),
        [
            ("output:\n  redaction_stlye: full\n",
             "redaction_stlye"),
            ("detections:\n  min_confidence: 0.5\n",
             "detections"),
            ("detection:\n  severity_threshold: urgent\n",
             "severity_threshold"),
            ("compliance:\n  frameworks: [HIPPA]\n",
             "frameworks"),
            ("logging:\n  level: LOUD\n",
             "level"),
            ("output: [full\n",
             CONFIG_NAME),
            ("- output\n",
             CONFIG_NAME),
        ],
    )
    def test_bad_setting_is_named_instead_of_ignored(
        self,
        data_dir: Path,
        content: str,
        named: str,
    ) -> None:
        _configure(content)
        result = _scan(data_dir)
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)
        assert named in result.stderr

    @pytest.mark.parametrize(
        "content",
        [
            "",
            "detection:\nscan:\n",
            "scan:\n  file:\ndetection:\n  allowlists:\n",
            "detection:\n  allowlists:\n    values:\n",
        ],
    )
    def test_empty_keys_mean_the_default(self, tmp_path: Path, content: str) -> None:
        path = tmp_path / "empty.yml"
        path.write_text(content)
        assert load_config(path) == ScanConfig()


class TestSettingsTakeEffect:
    def test_severity_threshold(self, data_dir: Path) -> None:
        _configure("detection:\n  severity_threshold: critical\n")
        found = _findings(_scan(data_dir, "-f", "json"))
        assert {f["severity"] for f in found} == {"critical"}

    @pytest.mark.parametrize(
        ("domain",
         "reported"),
        [
            ("corp.org",
             []),
            ("CORP.ORG",
             []),
            ("org",
             []),
            ("rp.org",
             ["PII_EMAIL"]),
        ],
    )
    def test_allowlisted_email_domain(
        self,
        data_dir: Path,
        domain: str,
        reported: list[str],
    ) -> None:
        _configure(f"detection:\n  allowlists:\n    domains: [{domain}]\n")
        rules = [f["rule_id"] for f in _findings(_scan(data_dir, "-f", "json"))]
        assert [rule for rule in rules if rule == "PII_EMAIL"] == reported
        assert "PII_SSN" in rules

    def test_compliance_frameworks(self, data_dir: Path) -> None:
        _configure("compliance:\n  frameworks: [GDPR]\n")
        found = _findings(_scan(data_dir, "-f", "json"))
        assert {tag for f in found for tag in f["compliance_frameworks"]} == {"GDPR"}

    def test_every_mapped_framework_is_reported_by_default(
        self,
        data_dir: Path
    ) -> None:
        found = _findings(_scan(data_dir, "-f", "json"))
        ssn = next(f for f in found if f["rule_id"] == "PII_SSN")
        assert ssn["compliance_frameworks"] == ["CCPA", "GDPR", "GLBA", "HIPAA"]

    def test_output_format(self, data_dir: Path) -> None:
        _configure("output:\n  format: json\n")
        assert _findings(_scan(data_dir))

    def test_format_option_wins_over_the_file(self, data_dir: Path) -> None:
        _configure("output:\n  format: csv\n")
        assert _findings(_scan(data_dir, "-f", "json"))

    def test_output_file(self, data_dir: Path, tmp_path_factory: Any) -> None:
        out = tmp_path_factory.mktemp("reports") / "out.json"
        _configure(f"output:\n  format: json\n  output_file: {out}\n")
        assert _scan(data_dir).exit_code == 0
        assert json.loads(out.read_text())["findings"]

    def test_output_option_wins_over_the_file(self, data_dir: Path) -> None:
        _configure("output:\n  format: json\n  output_file: from-file.json\n")
        _scan(data_dir, "-o", "from-option.json")
        assert Path("from-option.json").exists()
        assert not Path("from-file.json").exists()

    def test_color_can_be_turned_off_on_a_terminal(
        self,
        data_dir: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.setenv("TERM", "xterm-256color")
        monkeypatch.delenv("NO_COLOR", raising = False)
        colored = _scan(data_dir)
        assert COLOR_CODE.search(colored.stdout)
        assert COLOR_CODE.search(colored.stderr)
        _configure("output:\n  color: false\n")
        plain = _scan(data_dir)
        assert not COLOR_CODE.search(plain.stdout + plain.stderr)


class TestLoggingSettings:
    def test_console_reports_progress_by_default(self, data_dir: Path) -> None:
        assert "file_scan_complete" in _scan(data_dir).stderr

    def test_machine_formats_are_quiet_by_default(self, data_dir: Path) -> None:
        assert _scan(data_dir, "-f", "json").stderr == ""

    def test_level_is_used_in_every_format(self, data_dir: Path) -> None:
        _configure("logging:\n  level: ERROR\n")
        assert "file_scan_complete" not in _scan(data_dir).stderr
        _configure("logging:\n  level: INFO\n")
        assert "file_scan_complete" in _scan(data_dir, "-f", "json").stderr

    def test_verbose_setting_matches_the_option(self, data_dir: Path) -> None:
        _configure("output:\n  verbose: true\n  format: json\n")
        assert "file_scan_complete" in _scan(data_dir).stderr

    def test_json_lines(self, data_dir: Path) -> None:
        _configure("logging:\n  json_output: true\n")
        events = [json.loads(line) for line in _scan(data_dir).stderr.splitlines()]
        assert "file_scan_complete" in {event["event"] for event in events}

    def test_log_file_is_plain_text(self, data_dir: Path) -> None:
        _configure("logging:\n  log_file: scan.log\n")
        _scan(data_dir)
        written = Path("scan.log").read_text()
        assert "file_scan_complete" in written
        assert "\x1b[" not in written


class TestShippedSample:
    def test_sample_scans_like_the_defaults(self) -> None:
        sample = load_config(PROJECT_ROOT / CONFIG_NAME)
        defaults = ScanConfig()
        assert set(sample.detection.allowlists.values) == KNOWN_TEST_VALUES
        assert sample.detection.allowlists.domains == ["example.com", "test.com"]
        sample.detection.allowlists = defaults.detection.allowlists
        assert sample == defaults

    def test_sample_lists_every_setting(self) -> None:
        from ruamel.yaml import YAML

        raw = YAML(typ = "safe").load(PROJECT_ROOT / CONFIG_NAME)
        written = {**raw.pop("scan"), **raw}
        for section, settings in ScanConfig().model_dump().items():
            assert set(written[section]) == set(settings), section
