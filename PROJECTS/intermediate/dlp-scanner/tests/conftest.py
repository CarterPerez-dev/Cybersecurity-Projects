"""
©AngelaMos | 2026
conftest.py

Fixtures that the tests share

isolated_environment runs around every test. It sets an empty working
directory and home directory, so a config file of your own has no effect,
and a terminal width of 120. Afterwards it puts the loggers back, because
every scan command sets them up anew.

Key exports:
  temp_dir, temp_dir_with_pii - an empty folder, and one with known PII
  default_config, sample_finding - not used by any test so far

Connects to:
  test_file_scanner.py, test_db_scanner.py - take their folders from here
  config.py, models.py - ScanConfig, Location, and Finding
"""

import logging
import os
import tempfile
from pathlib import Path
from collections.abc import Generator, Iterator

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.models import Finding, Location


def pytest_configure() -> None:
    """
    Keep the files of the tests where programs may run, which /tmp may forbid
    """
    if "PYTEST_DEBUG_TEMPROOT" not in os.environ:
        cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
        cache.mkdir(parents = True, exist_ok = True)
        os.environ["PYTEST_DEBUG_TEMPROOT"] = str(cache)


@pytest.fixture(autouse = True)
def isolated_environment(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[None]:
    """
    Keep config files, log settings and terminal settings away from every test
    """
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    monkeypatch.setenv("COLUMNS", "120")
    monkeypatch.delenv("FORCE_COLOR", raising = False)
    monkeypatch.delenv("TTY_COMPATIBLE", raising = False)

    root, package = logging.getLogger(), logging.getLogger("dlp_scanner")
    handlers, levels = root.handlers[:], (root.level, package.level)
    yield
    root.handlers[:] = handlers
    root.setLevel(levels[0])
    package.setLevel(levels[1])


@pytest.fixture
def default_config() -> ScanConfig:
    """
    Provide a default ScanConfig instance
    """
    return ScanConfig()


@pytest.fixture
def sample_location() -> Location:
    """
    Provide a sample file location
    """
    return Location(
        source_type = "file",
        uri = "test/employees.csv",
        line = 42,
        column = 15,
    )


@pytest.fixture
def sample_finding(sample_location: Location) -> Finding:
    """
    Provide a sample finding
    """
    return Finding(
        rule_id = "PII_SSN",
        rule_name = "US Social Security Number",
        severity = "critical",
        confidence = 0.95,
        location = sample_location,
        redacted_snippet = "...SSN: ***-**-6789...",
        compliance_frameworks = ["HIPAA",
                                 "CCPA"],
        remediation = "Encrypt or remove SSN data",
    )


@pytest.fixture
def temp_dir() -> Generator[Path, None, None]:
    """
    Provide a temporary directory for test files
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def temp_dir_with_pii(
    temp_dir: Path,
) -> Path:
    """
    Provide a temp directory containing files with known PII
    """
    csv_path = temp_dir / "employees.csv"
    csv_path.write_text(
        "name,ssn,email\n"
        "John Doe,456-78-9012,john@example.com\n"
        "Jane Smith,234-56-7890,jane@example.com\n"
    )

    txt_path = temp_dir / "clean.txt"
    txt_path.write_text("No sensitive data here at all.")

    json_path = temp_dir / "config.json"
    json_path.write_text('{"api_key": "sk_live_abc123def456ghi789jkl012mno345"}\n')

    return temp_dir
