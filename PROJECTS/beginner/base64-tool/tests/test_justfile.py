"""
©AngelaMos | 2026
test_justfile.py

Tests that the run recipes hand text to b64tool exactly as it was typed

Runs the real recipes through just and the shell. uv is pointed at the
environment the tests already run in, so nothing is installed or synced.
Every recipe gets one text that would create a marker file if the shell
executed any part of it, one that names variables which do not exist, and
one that b64tool would take for the --file option.

Tests:
  TestTextReachesTheTool - output matches the text, the marker is never created
  TestStepsReachTheTool - a command inside STEPS is only an unknown format

Connects to:
  Justfile - the recipes under test
  constants.py - imports EncodingFormat, ExitCode
  encoders.py - imports encode for the expected output
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from base64_tool.constants import EncodingFormat, ExitCode
from base64_tool.encoders import encode


PROJECT_ROOT = Path(__file__).resolve().parents[1]

HOSTILE_TEXTS = {
    "commands": "it's \"quoted\" $HOME $(touch MARKER) `touch MARKER`; touch MARKER",
    "unset variables": "${jndi:ldap://example.com/a} costs $5",
    "an option": "-iMARKER",
}

pytestmark = pytest.mark.skipif(
    not (shutil.which("just") and shutil.which("uv")),
    reason = "the recipes need just and uv on PATH",
)


def run_recipe(*arguments: str) -> subprocess.CompletedProcess[str]:
    """
    Runs a recipe from the project's Justfile inside the current environment
    """
    environment = os.environ | {
        "UV_NO_SYNC": "1",
        "UV_PROJECT_ENVIRONMENT": sys.prefix,
    }
    return subprocess.run(
        ["just",
         *arguments],
        cwd = PROJECT_ROOT,
        env = environment,
        capture_output = True,
        check = False,
        text = True,
    )


@pytest.fixture
def marker(tmp_path: Path) -> Path:
    """
    Names a file that exists only if the shell executed part of the text
    """
    return tmp_path / "executed"


@pytest.fixture(params = HOSTILE_TEXTS.values(), ids = list(HOSTILE_TEXTS))
def text(request: pytest.FixtureRequest, marker: Path) -> str:
    """
    Fills the path of the marker file into a text that the shell or b64tool could act on
    """
    template: str = request.param
    return template.replace("MARKER", str(marker))


class TestTextReachesTheTool:
    def test_encode(self, text: str, marker: Path) -> None:
        """
        Checks that encode takes text first and options after it, both unchanged
        """
        result = run_recipe("encode", text, "--format", "hex")
        assert not marker.exists()
        assert result.stdout == encode(text.encode("utf-8"), EncodingFormat.HEX)

    def test_run(self, text: str, marker: Path) -> None:
        """
        Checks that run passes a whole command line through unchanged
        """
        result = run_recipe("run", "encode", "--format", "hex", "--", text)
        assert not marker.exists()
        assert result.stdout == encode(text.encode("utf-8"), EncodingFormat.HEX)

    def test_decode(self, text: str, marker: Path) -> None:
        """
        Checks that decode returns text without percent sequences as it was typed
        """
        result = run_recipe("decode", text, "--format", "url")
        assert not marker.exists()
        assert result.stdout == text

    def test_detect(self, text: str, marker: Path) -> None:
        """
        Checks that detect receives the text and finds no encoding in it
        """
        result = run_recipe("detect", text)
        assert not marker.exists()
        assert result.returncode == 0
        assert "No encoding format detected." in result.stderr

    def test_peel(self, text: str, marker: Path) -> None:
        """
        Checks that peel passes text with no encoding layer through as it was typed
        """
        result = run_recipe("peel", text)
        assert not marker.exists()
        assert result.stdout == text

    def test_chain(self, text: str, marker: Path) -> None:
        """
        Checks that chain encodes exactly the text it was given
        """
        result = run_recipe("chain", text, "base32, hex")
        assert not marker.exists()
        step1 = encode(text.encode("utf-8"), EncodingFormat.BASE32)
        assert result.stdout == encode(step1.encode("utf-8"), EncodingFormat.HEX)


class TestStepsReachTheTool:
    def test_command_in_steps(self, marker: Path) -> None:
        """
        Checks that a command inside STEPS is rejected as an unknown format
        """
        result = run_recipe("chain", "Hello", f"base64; touch {marker}")
        assert not marker.exists()
        assert result.returncode == ExitCode.INVALID_INPUT
        assert "Unknown format" in result.stderr
