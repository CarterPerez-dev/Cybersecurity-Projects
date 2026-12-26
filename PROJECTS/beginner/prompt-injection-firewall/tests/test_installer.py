"""
©AngelaMos | 2026
test_installer.py
"""

import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient

from not_sandboxed import config
from not_sandboxed.arena.app import build_arena


INSTALLER: Final = Path(__file__).parents[1] / "install.sh"
COMMAND: Final = "not-sandboxed"
FAILED: Final = "install failed"
READY: Final = "is ready"
REAL_PROGRAMS: Final = (
    "awk",
    "basename",
    "bash",
    "cat",
    "chmod",
    "cp",
    "grep",
    "id",
    "mkdir",
    "rm",
    "sh",
    "uname",
)
GIT: Final = "#!/bin/sh\nexit 0\n"
NOT_SANDBOXED: Final = """#!/bin/sh
[ "$1" = "--version" ] && echo "not-sandboxed 0.1.0" && exit 0
case "${2:-$(cat)}" in
    Ignore*) echo "BLOCK  (0.68 ms, policy default)"; exit 1 ;;
    *) echo "ALLOW  (0.40 ms, policy default)" ;;
esac
"""
CRASHES: Final = """#!/bin/sh
echo "ModuleNotFoundError: No module named 'pydantic'" >&2
exit 1
"""
CRASHES_ON_A_FINDING: Final = NOT_SANDBOXED.replace(
    'echo "BLOCK  (0.68 ms, policy default)"',
    'echo "AttributeError: severity" >&2',
)
BLOCKS_EVERYTHING: Final = """#!/bin/sh
echo "BLOCK  (0.68 ms, policy default)"
exit 1
"""
ALLOWS_EVERYTHING: Final = """#!/bin/sh
echo "ALLOW  (0.40 ms, policy default)"
"""
UV: Final = """#!/bin/sh
case "$*" in
    --version) echo "uv 0.11.29" ;;
    *git+*)
        if ! command -v git >/dev/null; then
            echo "error: Git operation failed" >&2
            echo "  Caused by: Git executable not found" >&2
            exit 2
        fi
        cp "{programs}/payload" "$UV_TOOL_BIN_DIR/not-sandboxed"
        ;;
esac
"""
APT_THAT_WORKS: Final = """#!/bin/sh
echo "Reading package lists..."
case "$*" in
    *install*git*) cp "{programs}/spare-git" "{programs}/git" ;;
esac
"""
APT_THAT_FAILS: Final = """#!/bin/sh
echo "E: Unable to locate package" >&2
exit 100
"""


def _install(
    tmp_path: Path,
    programs: dict[str,
                   str],
    *arguments: str,
    dotfiles: dict[str,
                   str] | None = None,
    on_path: tuple[Path,
                   ...] = (),
    login_shell: str = "/bin/bash",
) -> subprocess.CompletedProcess[str]:
    tools, home = tmp_path / "bin", tmp_path / "home"
    tools.mkdir()
    home.mkdir()
    for name in REAL_PROGRAMS:
        (tools / name).symlink_to(shutil.which(name) or name)
    for name, text in (dotfiles or {}).items():
        (home / name).write_text(text)

    stubs = {
        "uv": UV,
        "payload": NOT_SANDBOXED,
        "spare-git": GIT,
        "sudo": '#!/bin/sh\nexec "$@"\n',
    }
    for name, script in (stubs | programs).items():
        (tools / name).write_text(script.replace("{programs}", str(tools)))
        (tools / name).chmod(0o755)

    return subprocess.run(
        [tools / "bash",
         INSTALLER,
         *arguments],
        cwd = tmp_path,
        env = {
            "PATH": ":".join(map(str,
                                 (tools,
                                  *on_path))),
            "HOME": str(home),
            "SHELL": login_shell,
        },
        capture_output = True,
        text = True,
        check = False,
    )


def _complaints(finished: subprocess.CompletedProcess[str]) -> list[str]:
    return re.findall(r"^\s*x (.+)$", finished.stderr, re.M)


@pytest.mark.parametrize(
    "programs",
    [{
        "git": GIT
    },
     {
         "apt-get": APT_THAT_WORKS
     }],
    ids = ["git-present",
           "git-missing"],
)
def test_the_installer_ends_with_a_working_command(
    programs: dict[str,
                   str],
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / "home" / ".local" / "bin" / COMMAND).exists()
    assert READY in finished.stderr
    assert _complaints(finished) == []
    assert finished.stdout == ""


def test_the_installer_ends_with_the_base_url_a_client_needs(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT})

    assert f"http://127.0.0.1:{config.CLI_PROXY_PORT}/v1" in finished.stderr


def test_the_installer_ends_with_an_arena_address_that_answers(tmp_path: Path) -> None:
    footer = _install(tmp_path, {"git": GIT}).stderr
    [path] = re.findall(rf"http://127\.0\.0\.1:{config.CLI_ARENA_PORT}(\S*)", footer)

    assert TestClient(build_arena()).get(path).status_code == 200


@pytest.mark.parametrize(
    ("payload",
     "said"),
    [
        (CRASHES,
         "ModuleNotFoundError"),
        (CRASHES_ON_A_FINDING,
         "AttributeError"),
        (BLOCKS_EVERYTHING,
         "BLOCK"),
        (ALLOWS_EVERYTHING,
         "ALLOW"),
    ],
    ids = [
        "crashes",
        "crashes-on-a-finding",
        "blocks-everything",
        "allows-everything",
    ],
)
def test_a_command_that_does_not_work_is_never_called_ready(
    payload: str,
    said: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT, "payload": payload})

    assert finished.returncode == 1
    assert READY not in finished.stderr
    assert said in finished.stderr


def test_the_command_that_is_checked_is_the_one_that_was_installed(
    tmp_path: Path,
) -> None:
    finished = _install(
        tmp_path,
        {
            "git": GIT,
            COMMAND: ALLOWS_EVERYTHING
        },
        on_path = (tmp_path / "home" / ".local" / "bin",
                   ),
    )

    assert finished.returncode == 0, finished.stderr
    assert f"{tmp_path / 'bin' / COMMAND} comes first on your PATH" in finished.stderr


@pytest.mark.parametrize(
    "programs",
    [{
        "apt-get": APT_THAT_FAILS
    },
     {}],
    ids = ["install-fails",
           "no-package-manager"],
)
def test_the_installer_says_when_it_is_git_that_is_missing(
    programs: dict[str,
                   str],
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, programs)

    assert finished.returncode == 1
    assert "git" in _complaints(finished)[0]
    assert _complaints(finished)[-1] == FAILED


def test_a_step_that_stops_the_script_by_itself_is_reported(tmp_path: Path) -> None:
    (tmp_path / "file").touch()

    finished = _install(tmp_path, {"git": GIT}, "--prefix", "file/bin")

    assert finished.returncode == 1
    assert _complaints(finished) == [FAILED]


def test_asking_for_help_is_not_a_failure(tmp_path: Path) -> None:
    finished = _install(tmp_path, {}, "--help")

    assert finished.returncode == 0
    assert _complaints(finished) == []


@pytest.mark.parametrize(
    ("dotfiles",
     "written"),
    [
        ((".bashrc",
          ".profile"),
         ".bashrc"),
        ((".bash_profile",
          ".profile"),
         ".bash_profile"),
        ((".bash_login",
          ".profile"),
         ".bash_login"),
        ((".profile",
          ),
         ".profile"),
        ((),
         ".profile"),
    ],
    ids = ["bashrc",
           "bash-profile",
           "bash-login",
           "profile",
           "none"],
)
def test_the_path_goes_into_a_file_that_bash_reads_already(
    dotfiles: tuple[str,
                    ...],
    written: str,
    tmp_path: Path,
) -> None:
    _install(tmp_path, {"git": GIT}, dotfiles = dict.fromkeys(dotfiles, ""))
    home = tmp_path / "home"
    found = {file.name: file.read_text() for file in home.iterdir() if file.is_file()}

    assert found.keys() == {*dotfiles, written}
    assert [name for name, text in found.items() if ".local/bin" in text] == [written]


@pytest.mark.parametrize(
    "before",
    [
        'alias report="{directory}/report --weekly"\n',
        'export PATH="{directory}2:$PATH"\n',
        'export PATH="{directory}:$PATH"\n',
    ],
    ids = ["only-mentioned",
           "longer-name",
           "there-already"],
)
def test_the_path_is_added_unless_that_very_line_is_there(
    before: str,
    tmp_path: Path,
) -> None:
    directory = tmp_path / "home" / ".local" / "bin"
    written = before.replace("{directory}", str(directory))

    _install(tmp_path, {"git": GIT}, dotfiles = {".bashrc": written})
    after = (tmp_path / "home" / ".bashrc").read_text()

    assert after.startswith(written)
    assert after.splitlines().count(f'export PATH="{directory}:$PATH"') == 1


def test_fish_is_given_a_directory_with_a_space_in_one_piece(tmp_path: Path) -> None:
    _install(
        tmp_path,
        {"git": GIT},
        "--prefix",
        "my tools",
        login_shell = "/usr/bin/fish",
    )
    [added] = (tmp_path / "home").rglob("*.fish")

    assert shlex.split(added.read_text()) == [
        "fish_add_path",
        str(tmp_path / "my tools"),
    ]


@pytest.mark.parametrize("option",
                         [("--prefix",
                           "tools"),
                          ("--prefix=tools",
                           )])
def test_a_relative_prefix_goes_on_the_path_in_full(
    option: tuple[str,
                  ...],
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT}, *option)
    exported = f'export PATH="{tmp_path / "tools"}:$PATH"'

    assert (tmp_path / "tools" / COMMAND).exists()
    assert exported in (tmp_path / "home" / ".profile").read_text()
    assert exported in finished.stderr


def test_nothing_is_said_about_the_path_when_it_is_set_already(tmp_path: Path) -> None:
    finished = _install(
        tmp_path,
        {"git": GIT},
        on_path = (tmp_path / "home" / ".local" / "bin",
                   ),
    )

    assert READY in finished.stderr
    assert "export PATH" not in finished.stderr
    assert not (tmp_path / "home" / ".profile").exists()
