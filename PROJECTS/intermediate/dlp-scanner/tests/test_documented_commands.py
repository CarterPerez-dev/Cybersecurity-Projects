"""
©AngelaMos | 2026
test_documented_commands.py
"""

import re
import shlex
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app


PROJECT_ROOT = Path(__file__).parents[1]
COMMAND = re.compile(r"^ *(?:uv run )?(dlp-scan [^#\n]+)", re.MULTILINE)


def assert_exist(commands: list[str]) -> None:
    """
    Ask the scanner for the help of every command that a reader is shown
    """
    assert commands
    for command in commands:
        arguments = shlex.split(command)[1 :]
        result = CliRunner().invoke(app, [*arguments, "--help"])
        assert result.exit_code == 0, command


@pytest.mark.parametrize("name", ["README.md", "learn/00-OVERVIEW.md"])
def test_every_shown_command_exists(name: str) -> None:
    assert_exist(COMMAND.findall((PROJECT_ROOT / name).read_text(encoding = "utf-8")))
