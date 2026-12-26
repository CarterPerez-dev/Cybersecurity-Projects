"""
©AngelaMos | 2026
test_documented_commands.py
"""

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app


PROJECT_ROOT = Path(__file__).parents[1]
COMMAND = re.compile(r"^ *(?:uv run )?(dlp-scan [^#\n]+)", re.MULTILINE)
INSTALLER_COMMAND = re.compile(r"^ {4}(dlp-scan .+?)(?: {2,}|$)", re.MULTILINE)


def _assert_exist(commands: list[str]) -> None:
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
    _assert_exist(COMMAND.findall((PROJECT_ROOT / name).read_text(encoding = "utf-8")))


def _install(home: Path, installed: Path) -> subprocess.CompletedProcess[str]:
    """
    Run the installer with a uv that puts a link to a command in place
    """
    uv = home / "tools" / "uv"
    uv.parent.mkdir(exist_ok = True)
    uv.write_text(
        '#!/bin/sh\n[ "$1 $2" != "tool install" ] '
        f'|| ln -sf "{installed}" "$UV_TOOL_BIN_DIR/dlp-scan"\n'
    )
    uv.chmod(0o755)
    return subprocess.run(
        [PROJECT_ROOT / "install.sh"],
        env = {
            "HOME": str(home),
            "PATH": f"{uv.parent}:/usr/bin:/bin",
            "SHELL": "/bin/bash",
        },
        capture_output = True,
        text = True,
        check = False,
    )


def test_installer_provides_the_bare_command(tmp_path: Path) -> None:
    command = Path(sys.executable).with_name("dlp-scan")
    done = _install(tmp_path, command)
    assert done.returncode == 0, done.stderr
    assert done.stdout == ""
    _assert_exist(INSTALLER_COMMAND.findall(done.stderr))

    _install(tmp_path, command)
    line = f'export PATH="{tmp_path}/.local/bin:$PATH"'
    assert (tmp_path / ".profile").read_text().splitlines().count(line) == 1


def test_installer_notices_a_command_that_finds_nothing(tmp_path: Path) -> None:
    done = _install(tmp_path, Path("/bin/true"))
    assert done.returncode == 1
    assert "self-check failed" in done.stderr
    assert "is ready" not in done.stderr
