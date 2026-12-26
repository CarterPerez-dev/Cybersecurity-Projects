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


def _install(
    home: Path,
    installed: Path,
    has_uv: bool = True,
) -> subprocess.CompletedProcess[str]:
    """
    Run the installer with a uv that puts a link to a command in place
    """
    tools = home / "tools"
    tools.mkdir(exist_ok = True)
    uv = tools / ("uv" if has_uv else "uv-on-the-web")
    curl = tools / "curl"
    uv.write_text(
        '#!/bin/sh\n[ "$1 $2" != "tool install" ] '
        f'|| ln -sf "{installed}" "$UV_TOOL_BIN_DIR/dlp-scan"\n'
    )
    curl.write_text(
        "#!/bin/sh\n"
        """echo 'mkdir -p "$HOME/.local/bin"'\n"""
        f"""echo 'cp "{uv}" "$HOME/.local/bin/uv"'\n"""
    )
    for tool in (uv, curl):
        tool.chmod(0o755)
    return subprocess.run(
        [PROJECT_ROOT / "install.sh"],
        env = {
            "HOME": str(home),
            "PATH": f"{tools}:/usr/bin:/bin",
            "SHELL": "/bin/bash",
        },
        capture_output = True,
        text = True,
        check = False,
    )


def _find_in_a_new(shell: str, home: Path) -> str:
    """
    Ask a bash that has just started where the command is
    """
    return subprocess.run(
        ["/bin/bash",
         shell,
         "command -v dlp-scan"],
        env = {
            "HOME": str(home),
            "PATH": "/usr/bin:/bin"
        },
        capture_output = True,
        text = True,
        check = False,
    ).stdout.strip()


@pytest.mark.parametrize("has_uv", [True, False])
def test_installer_provides_the_bare_command(tmp_path: Path, has_uv: bool) -> None:
    command = Path(sys.executable).with_name("dlp-scan")
    done = _install(tmp_path, command, has_uv)
    assert done.returncode == 0, done.stderr
    assert done.stdout == ""
    _assert_exist(INSTALLER_COMMAND.findall(done.stderr))
    for shell in ("-ic", "-lc"):
        assert _find_in_a_new(shell, tmp_path) == f"{tmp_path}/.local/bin/dlp-scan"

    _install(tmp_path, command, has_uv)
    line = f'export PATH="{tmp_path}/.local/bin:$PATH"'
    for name in (".bashrc", ".profile"):
        assert (tmp_path / name).read_text().splitlines().count(line) == 1


def test_installer_notices_a_command_that_finds_nothing(tmp_path: Path) -> None:
    done = _install(tmp_path, Path("/bin/true"))
    assert done.returncode == 1
    assert "self-check failed" in done.stderr
    assert "is ready" not in done.stderr
