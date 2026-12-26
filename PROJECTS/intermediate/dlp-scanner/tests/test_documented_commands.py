"""
©AngelaMos | 2026
test_documented_commands.py
"""

import re
import shlex
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app


PROJECT_ROOT = Path(__file__).parents[1]
COMMAND = re.compile(r'^(?:echo ")? *(?:uv run )?(dlp-scan [^"#\n]+)', re.MULTILINE)


def _commands(name: str) -> list[str]:
    """
    Collect the scanner commands a file shows to the reader
    """
    return COMMAND.findall((PROJECT_ROOT / name).read_text(encoding = "utf-8"))


@pytest.mark.parametrize("name", ["install.sh", "README.md", "learn/00-OVERVIEW.md"])
def test_every_shown_command_exists(name: str) -> None:
    commands = _commands(name)
    assert commands
    for command in commands:
        arguments = shlex.split(command)[1 :]
        result = CliRunner().invoke(app, [*arguments, "--help"])
        assert result.exit_code == 0, command


def test_installer_provides_the_bare_command() -> None:
    script = (PROJECT_ROOT / "install.sh").read_text(encoding = "utf-8")
    assert "uv tool install" in script
    assert not re.search(r"uv run dlp-scan", script)


def test_installer_finishes_when_the_shell_is_already_set_up(tmp_path: Path) -> None:
    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\n[ "$*" != "tool update-shell" ] || exit 2\n')
    uv.chmod(0o755)
    done = subprocess.run(
        [PROJECT_ROOT / "install.sh"],
        env = {"PATH": f"{tmp_path}:/usr/bin:/bin"},
        capture_output = True,
        text = True,
        check = False,
    )
    assert done.returncode == 0
    assert "new terminal" in done.stdout
    assert "dlp-scan file" in done.stdout
