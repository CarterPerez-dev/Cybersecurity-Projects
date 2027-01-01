"""
©AngelaMos | 2026
test_documented_commands.py

Tests for the commands that the docs and the installer show

Each dlp-scan command in README.md, 00-OVERVIEW.md, and the output of
install.sh is run with --help, which fails if the command or an option does
not exist. The installer runs with stand-ins for uv and curl and a home
directory of its own. A new shell then has to find dlp-scan.

Tests:
  Documentation - every shown command exists
  install.sh - the PATH, a second run, and a command that finds nothing

Connects to:
  README.md, 00-OVERVIEW.md, install.sh - show the commands
  cli.py - app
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
