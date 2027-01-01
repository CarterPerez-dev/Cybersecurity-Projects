"""
©AngelaMos | 2026
test_installer.py

Tests for install.sh, with stand-ins for the programs it calls

The script gets a home below tmp_path and stand-ins for uv, git, curl, and
sudo, so nothing is downloaded or installed for real. HOME is readonly when
it installs, because it can look up the real home of whoever runs the tests.
Stand-ins for id, stat, and [ pretend folders of another user.

Tests:
  Result - checked before it is called ready, every failure named, nothing left behind
  PATH - the startup files of each shell, --prefix, sudo and doas, older copies
  Owners - folders of somebody else, and the one command that gives them back
  Programs - git, uv, and a clone of the source, missing, too old, or cut off

Connects to:
  install.sh - the script under test
  app.py, config.py - the arena and the ports that the script names at its end
  pyproject.toml - the Python version that uv has to be asked for
  conftest.py - keeps tmp_path where stand-ins may run
"""

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tomllib
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient

from not_sandboxed import config
from not_sandboxed.arena.app import build_arena


PROJECT: Final = Path(__file__).parents[1]
INSTALLER: Final = PROJECT / "install.sh"
COMMAND: Final = "not-sandboxed"
SETTINGS: Final = tomllib.loads((PROJECT / "pyproject.toml").read_text())
PYTHON: Final = SETTINGS["project"]["requires-python"].removeprefix(">=")
FAILED: Final = "install failed"
READY: Final = "is ready"
EXPORT_LINE: Final = 'export PATH="{folder}:$PATH"'
FISH_LINE: Final = 'contains -- "{folder}" $PATH; or set -gx PATH "{folder}" $PATH'
PIPED_INSTALLER: Final = re.compile(r"curl -fsSL (\S+) \| bash -s -- (.+)$", re.M)
RAW_FILES: Final = (
    "https://raw.githubusercontent.com/CarterPerez-dev/Cybersecurity-Projects/main"
)
ON_GITHUB: Final = "https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main"
NOWHERE: Final = "/nowhere/to/be/found"
ERROR_OF_THE_SHELL: Final = ": line "
TIME_LIMIT: Final = 60
SIGNALS: Final = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
LAST_LINE: Final = "main </dev/null\n"
SHOW_FOLDERS: Final = 'CACHE_DIR="$CACHE_DIR" CONFIG_DIR="$CONFIG_DIR" env'
FOLDER_VARIABLES: Final = (
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "ZDOTDIR",
    "UV_CACHE_DIR",
    "UV_PYTHON_CACHE_DIR",
    "UV_PYTHON_INSTALL_DIR",
    "UV_TOOL_DIR",
)
REAL_PROGRAMS: Final = (
    "basename",
    "bash",
    "cat",
    "chmod",
    "cp",
    "cut",
    "date",
    "dirname",
    "env",
    "find",
    "grep",
    "gzip",
    "head",
    "ln",
    "mkdir",
    "mktemp",
    "mv",
    "rm",
    "sh",
    "sort",
    "stat",
    "tar",
    "tr",
    "uname",
)
CLONE: Final = Path("home", ".cache", COMMAND)
PROJECT_IN_CLONE: Final = Path("PROJECTS", "beginner", "prompt-injection-firewall")
ANOTHER_PROJECT: Final = Path("PROJECTS", "beginner", "hash-cracker")
ID: Final = """#!/bin/sh
case "$1" in -un) echo {name} ;; UNKNOWN) exit 1 ;; *) echo {uid} ;; esac
"""
SOMEBODY: Final = ID.format(name = "owner", uid = os.geteuid() or 1000)
SOMEBODY_WHO_OWNS_NOTHING: Final = ID.format(name = "owner", uid = os.geteuid() + 1)
SOMEBODY_FROM_A_DOMAIN: Final = ID.format(
    name = r"'CORP\jane'",
    uid = os.geteuid() + 1,
)
SOMEBODY_WITHOUT_A_NAME: Final = ID.format(
    name = f"{os.geteuid() + 1}; exit 1",
    uid = os.geteuid() + 1,
)
ROOT: Final = ID.format(name = "root", uid = 0)
GETENT: Final = """#!/bin/sh
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::${HOME%/*}/newcomer:/bin/bash"
"""
GIT: Final = f"""#!/bin/sh
[ -d "$PWD" ] || exit 128
case "$*" in
    clone*)
        for folder; do :; done
        [ ! -e "$folder" ] || exit 128
        case "$*" in *" --sparse "*) ;; *) mkdir -p "$folder/{ANOTHER_PROJECT}" ;; esac
        folder="$folder/{PROJECT_IN_CLONE}"
        mkdir -p "$folder"
        echo 'name = "not-sandboxed"' > "$folder/pyproject.toml"
        mkdir "$folder/bench" ;;
    *" pull --ff-only "*) : > "$2/{PROJECT_IN_CLONE}/newer" ;;
esac
"""
GIT_WITHOUT_THE_PROJECT: Final = GIT.replace(
    str(PROJECT_IN_CLONE),
    str(ANOTHER_PROJECT),
)
GIT_THAT_IS_CUT_OFF: Final = GIT.replace('mkdir "$folder/bench"', "exit 128")
GIT_THAT_CONVERTS_LINE_ENDS: Final = GIT.replace(
    "echo 'name = \"not-sandboxed\"'",
    """case "$*" in *" core.autocrlf=false "*) end='' ;; *) end='\\r' ;; esac
        printf "name = \\"not-sandboxed\\"$end\\n\"""",
)
GIT_THAT_ONLY_MAKES_WHOLE_CLONES: Final = GIT_THAT_CONVERTS_LINE_ENDS.replace(
    'case "$*" in\n',
    'case "$*" in\n    *" --sparse "*) exit 129 ;;\n',
    1,
)
GIT_THAT_CANNOT_CHOOSE_FOLDERS: Final = GIT_THAT_CONVERTS_LINE_ENDS.replace(
    'case "$*" in\n',
    'case "$*" in\n    *" sparse-checkout "*) exit 1 ;;\n',
    1,
)
GIT_WITHOUT_A_NETWORK: Final = "#!/bin/sh\nexit 128\n"
GIT_THAT_CANNOT_PULL: Final = GIT.replace('--ff-only "*)', '--ff-only "*) exit 1;')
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
echo "$TMPDIR|$*" >> "{programs}/uv.log"
case "${XDG_CACHE_HOME:-/}" in /*) ;; *) exit 2 ;; esac
pythons="${XDG_DATA_HOME:-$HOME/.local/share}/uv/python"
case "$*" in "tool install "*" --python {python} "*) ;; "tool install "*) exit 2 ;; esac
case "$*" in
    "tool install --force "*) ;;
    "tool install "*) [ ! -e "$UV_TOOL_BIN_DIR/not-sandboxed" ] || exit 2 ;;
esac
case "$*" in
    --version) echo "uv 0.11.29" ;;
    "python install "*)
        mkdir -p "$pythons"
        [ "$3" = --no-bin ] || : > "$HOME/.local/bin/python3.14" ;;
    *git+*)
        [ "$UV_NO_GITHUB_FAST_PATH" = 1 ] || exit 2
        if ! command -v git >/dev/null; then
            echo "error: Git operation failed" >&2
            echo "  Caused by: Git executable not found" >&2
            exit 2
        fi
        cp "{programs}/payload" "$UV_TOOL_BIN_DIR/not-sandboxed"
        ;;
    "tool install "*)
        for word; do
            if [ "$before" = --from ]; then
                [ -f "${word%%[#;]*}/pyproject.toml" ] || exit 2
                [ ! -e "$word/newer" ] || : > "$HOME/newer"
            fi
            before="$word"
        done
        cp "{programs}/payload" "$UV_TOOL_BIN_DIR/not-sandboxed"
        ;;
esac
"""
UV_THAT_KEEPS_THE_TOOL_TO_ITSELF: Final = UV.replace(
    'cp "{programs}/payload"',
    """(umask 077 && mkdir -p "$UV_TOOL_DIR/not-sandboxed/bin")
        (umask 077 && : > "$UV_TOOL_DIR/not-sandboxed/code.py")
        cp "{programs}/payload\"""",
)
UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS: Final = UV.replace(
    'cp "{programs}/payload"',
    """echo "$UV_TOOL_DIR|$UV_PYTHON_INSTALL_DIR" > "$HOME/kept-in"
        cp "{programs}/payload\"""",
)
UV_THAT_FETCHES_PYTHON_ONLY_ON_REQUEST: Final = UV.replace(
    'cp "{programs}/payload"',
    '[ -d "$pythons" ] || exit 2\n        cp "{programs}/payload"',
)
UV_WITH_AN_OLDER_BUILD: Final = UV.replace(
    'cp "{programs}/payload"',
    """built="{programs}/older-build"
        case "$*" in
            *" --reinstall-package not-sandboxed "*) built="{programs}/payload" ;;
        esac
        cp "$built\"""",
)
UV_THAT_REMEMBERS_THE_SOURCE: Final = UV.replace(
    '            if [ "$before" = --from ]; then\n',
    """            if [ "$before" = --from ]; then
                printf %s "$word" > "$HOME/source"
""",
)
UV_THAT_CANNOT_INSTALL: Final = UV.replace(
    'cp "{programs}/payload" "$UV_TOOL_BIN_DIR/not-sandboxed"',
    "exit 2",
)
UV_BEFORE_PYTHON_3_14: Final = """#!/bin/sh
[ "$1" = --version ] && echo "uv 0.8.24" && exit 0
exit 1
"""
WORKS: Final = "#!/bin/sh\n"
FAILS: Final = "#!/bin/sh\nexit 1\n"
ONLY_ELSEWHERE: Final = "#!/bin/sh\n[ ! -f pyproject.toml ] || exit 1\n"
DOCKER_WITHOUT_COMPOSE: Final = '#!/bin/sh\n[ "$1" != compose ]\n'
DOCKER_OF_SOMEBODY_ELSE: Final = '#!/bin/sh\n[ "$1" != info ]\n'
ZSH_WITH_A_FOLDER_OF_ITS_OWN: Final = """#!/bin/sh
echo "a greeting of .zshenv"
ZDOTDIR="$HOME/settings" exec sh "$@"
"""
RM_THAT_A_SIGNAL_HITS: Final = f"""#!/bin/sh
kill $$
exec {shutil.which('rm')} "$@"
"""
CURL_WITHOUT_A_NETWORK: Final = "#!/bin/sh\nexit 6\n"
UV_FROM_THE_WEB: Final = """#!/bin/sh
cat <<'SCRIPT'
for needed in tar gzip; do command -v "$needed" >/dev/null || exit 1; done
folder="${XDG_DATA_HOME:-$HOME/.local/share}/../bin"
folder="${UV_INSTALL_DIR:-${UV_UNMANAGED_INSTALL:-$folder}}"
mkdir -p "$folder"
cp "{programs}/spare-uv" "$folder/uv"
[ -n "$UV_UNMANAGED_INSTALL" ] || mkdir -p "$HOME/.config/uv"
[ -n "$UV_UNMANAGED_INSTALL$UV_NO_MODIFY_PATH" ] || echo "of uv" >> "$HOME/.profile"
SCRIPT
"""
UV_FROM_THE_WEB_WITH_AN_ERROR: Final = UV_FROM_THE_WEB.replace(
    "\nSCRIPT\n",
    "\nexit 1\nSCRIPT\n",
)
WGET: Final = UV_FROM_THE_WEB.replace(
    "#!/bin/sh\n",
    '#!/bin/sh\n[ "$*" = "-qO- https://astral.sh/uv/install.sh" ] || exit 4\n',
)
KEEP_HOME: Final = "readonly HOME\n"
SIGNAL_TWICE: Final = """
uv() {
    case "$1" in
        --version) echo "uv 0.14.0" ;;
        tool) kill "-$SIGNAL" $$ ;;
    esac
}
set -T
trap 'if [ "${FUNCNAME[0]-}" = finish ]; then kill "-$SIGNAL" $$; fi' DEBUG
"""
OF_SOMEBODY_ELSE: Final = "/usr"
SEVERAL_OWNERS: Final = f"""{KEEP_HOME}
[() {{
    case $1:${{THEIRS-}}: in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${{SHARED-}}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}}
"""
STAT: Final = f"""#!/bin/sh
for path; do :; done
case ":$THEIRS:$SHARED:" in *":$path:"*) echo "${{OWNER:-root}}"; exit ;; esac
exec {shutil.which('stat')} "$@"
"""
STAT_OF_MACOS: Final = '#!/bin/sh\n[ "$1 $2" = "-Lf %Su" ] && echo deploy\n'
GIVE_BACK: Final = re.compile(
    r"^(?:.+; )?parts of your home belong to (.+)\. "
    r"Run this installer again after:  (.+)$"
)
APT_THAT_WORKS: Final = """#!/bin/sh
[ "$BY_ROOT" = yes ] || exit 100
echo "Reading package lists..."
for package; do
    [ ! -e "{programs}/spare-$package" ] || cp "{programs}/spare-$package" "{programs}/$package"
done
"""
ANY_PACKAGE_MANAGER: Final = APT_THAT_WORKS.replace(
    '[ "$BY_ROOT" = yes ] || exit 100\n',
    'echo "by root: ${BY_ROOT:-no}, $*" >> "{programs}/package-manager.log"\n',
)
APT_THAT_KEEPS_THE_CTRL_C_TO_ITSELF: Final = f"""{APT_THAT_WORKS}
[ "$1" != install ] || {{ trap '' INT; kill -INT 0; }}
"""
APT_WITH_A_BROKEN_PACKAGE: Final = f"{APT_THAT_WORKS}exit 100\n"
APT_THAT_FAILS: Final = """#!/bin/sh
echo "E: Unable to locate package" >&2
exit 100
"""
AS_ROOT: Final = '#!/bin/sh\nBY_ROOT=yes exec "$@"\n'

needs_folders_of_somebody_else = pytest.mark.skipif(
    os.geteuid() == 0,
    reason = "every folder belongs to root",
)


def _install(
    tmp_path: Path,
    programs: Mapping[str,
                      str | None],
    *arguments: str,
    dotfiles: dict[str,
                   str] | None = None,
    on_path: tuple[Path,
                   ...] = (),
    login_shell: str = "/bin/bash",
    variables: Mapping[str,
                       str] | None = None,
    typed: str = "",
    first: str = KEEP_HOME,
) -> subprocess.CompletedProcess[str]:
    """
    Run the installer in a home of its own, with stand-ins for what it calls
    """
    tools, home = tmp_path / "bin", tmp_path / "home"
    shutil.rmtree(tools, ignore_errors = True)
    tools.mkdir()
    home.mkdir(exist_ok = True)
    (tools / "bash-env").write_text(first)
    for name, text in (dotfiles or {}).items():
        (home / name).write_text(text)

    stubs = {
        "id": SOMEBODY,
        "uv": UV,
        "spare-uv": UV,
        "curl": UV_FROM_THE_WEB,
        "spare-curl": UV_FROM_THE_WEB,
        "payload": NOT_SANDBOXED,
        "spare-git": GIT,
        "spare-gzip": WORKS,
        "spare-tar": WORKS,
        "sudo": AS_ROOT,
        **programs,
    }
    for name in REAL_PROGRAMS:
        if name not in stubs:
            (tools / name).symlink_to(shutil.which(name) or name)
    for name, script in stubs.items():
        if script is not None:
            text = script.replace("{programs}", str(tools)).replace("{python}", PYTHON)
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)

    command = ["-c", typed, "typed"] if typed else ["-s", "--"]
    return subprocess.run(
        [tools / "bash",
         *command,
         *arguments],
        input = INSTALLER.read_text(),
        cwd = tmp_path,
        env = {
            "PATH": ":".join(map(str,
                                 (tools,
                                  *on_path))),
            "HOME": str(home),
            "SHELL": login_shell,
            "BASH_ENV": str(tools / "bash-env"),
            **(variables or {}),
        },
        capture_output = True,
        text = True,
        check = False,
        timeout = TIME_LIMIT,
        start_new_session = True,
    )


def _leave_to_somebody_else(*folders: Path) -> dict[str, str]:
    """
    Make folders that belong to another user as far as the installer can tell
    """
    for folder in folders:
        folder.mkdir(parents = True, exist_ok = True)
    return {"THEIRS": ":".join(map(str, folders))}


def _run_instead_of_installing(
    tmp_path: Path,
    commands: str,
    programs: Mapping[str,
                      str | None],
    *arguments: str,
    variables: Mapping[str,
                       str],
    first: str = KEEP_HOME,
) -> str:
    """
    Give all of the installer but its last line to bash, and then other commands
    """
    script = INSTALLER.read_text()
    assert script.endswith(LAST_LINE)
    finished = _install(
        tmp_path,
        programs,
        *arguments,
        variables = variables,
        typed = script.removesuffix(LAST_LINE) + commands,
        first = first,
    )
    assert finished.returncode == 0, finished.stderr
    return finished.stdout


def _folders_in_use(
    tmp_path: Path,
    user: str,
    variables: Mapping[str,
                       str],
) -> dict[str,
          str]:
    """
    Ask the installer where it and uv would put things
    """
    shown = _run_instead_of_installing(
        tmp_path,
        SHOW_FOLDERS,
        {"id": user},
        "--prefix",
        "tools",
        variables = variables,
        first = "",
    )
    used = dict(line.split("=", 1) for line in shown.splitlines())
    names = {"CACHE_DIR", "CONFIG_DIR", "HOME", *FOLDER_VARIABLES}
    return {name: used[name] for name in names & used.keys()}


def _in_a_new_bash(command: str) -> str:
    """
    Paste a command into a bash that has just started
    """
    return subprocess.run(
        ["/bin/bash",
         "-c",
         command],
        capture_output = True,
        text = True,
        check = True,
        timeout = TIME_LIMIT,
    ).stdout.strip()


def _uname(system: str, machine: str) -> str:
    """
    Make a stand-in for uname that tells of another system
    """
    return f'#!/bin/sh\n[ "$1" = -m ] && echo {machine} || echo {system}\n'


def _complaints(finished: subprocess.CompletedProcess[str]) -> list[str]:
    """
    Find the errors that the installer printed
    """
    return re.findall(r"^\s*x (.+)$", finished.stderr, re.M)


def _commands_shown(finished: subprocess.CompletedProcess[str]) -> dict[str, str]:
    """
    Tell which commands need a clone, and how each of them enters it
    """
    return dict(re.findall(r"^  (\S.+?): +(cd .+) && ", finished.stderr, re.M))


def _path_line(shell: str, folder: Path) -> str:
    """
    Tell which line puts a folder on the path of every new shell of a kind
    """
    line = FISH_LINE if shell == "fish" else EXPORT_LINE
    return line.replace("{folder}", str(folder))


@pytest.fixture
def programs_hear_signals() -> Iterator[None]:
    """
    Undo for the programs of a test that pytest may have been told to ignore signals
    """
    before = {number: signal.signal(number, signal.SIG_DFL) for number in SIGNALS}
    yield
    for number, handler in before.items():
        signal.signal(number, handler)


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


def test_the_installer_ends_with_the_address_of_the_docs(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT})

    assert finished.stderr.endswith(f"docs: {ON_GITHUB}/{PROJECT_IN_CLONE}\n")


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
    assert "export PATH=" not in finished.stderr


def test_the_installer_says_which_program_this_terminal_runs(tmp_path: Path) -> None:
    another = tmp_path / "bin" / COMMAND
    advice = "open a new one, and delete that file if it runs there too, or run:"

    finished = _install(tmp_path, {"git": GIT, COMMAND: ALLOWS_EVERYTHING})

    assert finished.returncode == 0, finished.stderr
    assert f"this terminal still runs {another}; {advice}\n" in finished.stderr
    assert "existing install" not in finished.stderr


def test_nothing_is_left_to_do_where_the_terminal_finds_the_command(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    folder = home / ".local" / "bin"

    finished = _install(
        tmp_path,
        {"git": GIT},
        on_path = (folder,
                   ),
    )

    assert finished.returncode == 0, finished.stderr
    assert f"{folder} already on PATH" in finished.stderr
    assert "  ! " not in finished.stderr
    assert {there.name for there in home.iterdir()} == {".cache", ".local"}


def test_an_update_names_the_file_that_it_replaces(tmp_path: Path) -> None:
    installed = tmp_path / "home" / ".local" / "bin" / COMMAND

    _install(tmp_path, {"git": GIT})
    finished = _install(tmp_path, {"git": GIT, COMMAND: ALLOWS_EVERYTHING})

    assert f"existing install at {installed}, updating" in finished.stderr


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


@pytest.mark.parametrize(
    ("system",
     "machine",
     "complaint"),
    [
        ("MINGW64_NT-10.0-22631",
         "x86_64",
         "Windows unsupported. Use WSL, or: uv"),
        ("FreeBSD",
         "amd64",
         "unsupported OS: FreeBSD"),
        ("Linux",
         "riscv64",
         "unsupported arch: riscv64"),
    ],
)
def test_a_system_that_is_not_supported_is_named(
    system: str,
    machine: str,
    complaint: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"uname": _uname(system, machine)})

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(complaint)


@pytest.mark.parametrize(
    ("system",
     "machine"),
    [("Darwin",
      "arm64"),
     ("Linux",
      "aarch64")],
)
def test_macos_and_arm_are_supported(
    system: str,
    machine: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT, "uname": _uname(system, machine)})

    assert finished.returncode == 0, finished.stderr


def test_a_step_that_stops_the_script_by_itself_is_reported(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"uname": FAILS})

    assert finished.returncode == 1
    assert _complaints(finished) == [FAILED]


@needs_folders_of_somebody_else
@pytest.mark.parametrize("is_folder", [True, False])
def test_a_cache_that_cannot_be_written_is_named(
    is_folder: bool,
    tmp_path: Path,
) -> None:
    cache = tmp_path / "home" / ".cache"
    cache.parent.mkdir()
    if is_folder:
        cache.mkdir(mode = 0o500)
    else:
        cache.touch()

    finished = _install(tmp_path, {"git": GIT}, "--with-source")

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(f"cannot write to {cache}; give")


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
         {".bashrc",
          ".profile"}),
        ((".bash_profile",
          ".bash_login",
          ".profile"),
         {".bashrc",
          ".bash_profile"}),
        ((".bash_login",
          ".profile"),
         {".bashrc",
          ".bash_login"}),
        ((".profile",
          ),
         {".bashrc",
          ".profile"}),
        ((),
         {".bashrc",
          ".profile"}),
    ],
    ids = ["bashrc",
           "bash-profile",
           "bash-login",
           "profile",
           "none"],
)
def test_the_path_goes_into_a_file_of_the_terminal_and_one_of_the_login(
    dotfiles: tuple[str,
                    ...],
    written: set[str],
    tmp_path: Path,
) -> None:
    _install(tmp_path, {"git": GIT}, dotfiles = dict.fromkeys(dotfiles, ""))
    home = tmp_path / "home"
    found = {file.name: file.read_text() for file in home.iterdir() if file.is_file()}

    assert found.keys() == {*dotfiles, *written}
    assert {name for name, text in found.items() if ".local/bin" in text} == written


def test_a_login_file_that_reads_bashrc_stays_as_it_is(tmp_path: Path) -> None:
    reads_bashrc = "[ -f ~/.bashrc ] && . ~/.bashrc\n"

    _install(tmp_path, {"git": GIT}, dotfiles = {".bash_profile": reads_bashrc})
    home = tmp_path / "home"

    assert (home / ".bash_profile").read_text() == reads_bashrc
    assert ".local/bin" in (home / ".bashrc").read_text()


def test_a_folder_that_only_the_installer_has_on_its_path_is_added(
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "curl": UV_FROM_THE_WEB, "spare-uv": UV, "uv": None}

    finished = _install(tmp_path, programs)

    line = _path_line("bash", tmp_path / "home" / ".local" / "bin")

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / "home" / ".local" / "bin" / "uv").exists()
    for name in (".bashrc", ".profile"):
        assert (tmp_path / "home" / name).read_text() == f"\n{line}\n"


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

    assert added.read_text() == _path_line("fish", tmp_path / "my tools") + "\n"


@pytest.mark.parametrize(
    ("option",
     "folder"),
    [
        (("--prefix",
          "tools"),
         "tools"),
        (("--prefix=tools",
          ),
         "tools"),
        (("--prefix=tools/",
          ),
         "tools"),
        (("--prefix=~/tools",
          ),
         "home/tools"),
        (("--prefix=~",
          ),
         "home"),
    ],
)
def test_a_prefix_goes_on_the_path_in_full(
    option: tuple[str,
                  ...],
    folder: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT, "uv": None}, *option)
    exported = f'export PATH="{tmp_path / folder}:$PATH"'

    assert (tmp_path / folder / COMMAND).exists()
    assert (tmp_path / folder / "uv").exists()
    assert exported in (tmp_path / "home" / ".profile").read_text()
    assert exported in finished.stderr


@pytest.mark.parametrize(
    ("option",
     "complaint"),
    [
        (("--prefix",
          ),
         "--prefix needs a directory"),
        (("--prefix=",
          ),
         "--prefix needs a directory"),
        (("--prefix",
          ""),
         "--prefix needs a directory"),
        (("--with-sources",
          ),
         "unknown option: --with-sources (try --help)"),
    ],
)
def test_an_option_that_cannot_be_used_installs_nothing(
    option: tuple[str,
                  ...],
    complaint: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT}, *option)

    assert finished.returncode == 1
    assert _complaints(finished) == [complaint, FAILED]
    assert not (tmp_path / COMMAND).exists()
    assert list((tmp_path / "home").iterdir()) == []


@pytest.mark.parametrize("folder", ["file/bin", "link/bin"])
def test_a_prefix_that_cannot_be_written_is_named_at_once(
    folder: str,
    tmp_path: Path,
) -> None:
    (tmp_path / "file").touch()
    (tmp_path / "link").symlink_to(NOWHERE)

    finished = _install(tmp_path, {"git": GIT}, "--with-source", "--prefix", folder)
    told = f"cannot write to {tmp_path / folder}; choose another"

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(told)
    assert not (tmp_path / CLONE).exists()


def test_a_folder_with_the_name_of_the_command_stays_as_it_is(tmp_path: Path) -> None:
    folder = tmp_path / "tools" / COMMAND
    folder.mkdir(parents = True)

    finished = _install(tmp_path, {"git": GIT}, "--prefix", "tools")

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(f"{folder} is a folder; choose another")
    assert "existing install" not in finished.stderr
    assert list(folder.iterdir()) == []


@pytest.mark.parametrize(
    ("shell",
     "variable",
     "written"),
    [
        ("zsh",
         "ZDOTDIR",
         ".zshrc"),
        ("fish",
         "XDG_CONFIG_HOME",
         "fish/conf.d/not-sandboxed.fish"),
    ],
)
def test_the_path_goes_where_the_shell_was_told_to_read(
    shell: str,
    variable: str,
    written: str,
    tmp_path: Path,
) -> None:
    folder = tmp_path / "settings"
    folder.mkdir()

    _install(
        tmp_path,
        {"git": GIT},
        login_shell = f"/usr/bin/{shell}",
        variables = {variable: str(folder)},
    )

    assert ".local/bin" in (folder / written).read_text()


@pytest.mark.parametrize("shell", ["sh", "ash", "dash", "mksh", "ksh93"])
def test_the_path_goes_into_the_login_file_of_a_plain_shell(
    shell: str,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"

    _install(tmp_path, {"git": GIT}, login_shell = f"/bin/{shell}")

    line = _path_line(shell, home / ".local" / "bin")
    assert (home / ".profile").read_text() == f"\n{line}\n"


def test_the_settings_of_other_shells_are_left_to_their_user(tmp_path: Path) -> None:
    home = tmp_path / "home"

    finished = _install(tmp_path, {"git": GIT}, login_shell = "/usr/bin/tcsh")
    told = "to the front of the PATH in the settings of tcsh yourself\n"

    assert finished.returncode == 0, finished.stderr
    assert f"! add {home / '.local' / 'bin'} {told}" in finished.stderr
    assert "export PATH=" not in finished.stderr
    assert {there.name for there in home.iterdir()} == {".cache", ".local"}


@needs_folders_of_somebody_else
def test_root_keeps_a_folder_that_others_can_change_off_its_path(
    tmp_path: Path,
) -> None:
    home, folder = tmp_path / "home", tmp_path / "tools"
    programs = {"git": GIT, "id": ROOT, "chmod": WORKS}

    finished = _install(tmp_path, programs, "--prefix", "tools")
    line = _path_line("bash", folder)
    told = f"add {folder} to the PATH of whoever uses it, or run:\n\n      {line}\n"

    assert finished.returncode == 0, finished.stderr
    assert f"! this terminal does not find {COMMAND} yet; {told}" in finished.stderr
    assert not {".bashrc", ".profile"} & {there.name for there in home.iterdir()}


def test_root_gets_a_folder_that_only_root_can_change_on_its_path(
    tmp_path: Path,
) -> None:
    _run_instead_of_installing(
        tmp_path,
        "others_can_change() { return 1; }; wire_path",
        {"id": ROOT},
        "--prefix",
        "/opt/tools",
        variables = {},
    )
    line = _path_line("bash", Path("/opt/tools"))

    assert line in (tmp_path / "home" / ".bashrc").read_text().splitlines()


def test_zsh_is_asked_for_a_folder_that_it_does_not_export(tmp_path: Path) -> None:
    folder = tmp_path / "home" / "settings"
    folder.mkdir(parents = True)
    programs = {"git": GIT, "zsh": ZSH_WITH_A_FOLDER_OF_ITS_OWN}

    _install(tmp_path, programs, login_shell = "/usr/bin/zsh")

    assert ".local/bin" in (folder / ".zshrc").read_text()


@pytest.mark.parametrize(
    ("shell",
     "blocked",
     "advice"),
    [
        ("bash",
         (".bashrc",
          ),
         "add that line and open a new one"),
        ("bash",
         (".bashrc",
          ".profile"),
         "add that line and open a new one"),
        ("fish",
         (".config",
          ),
         "add that line and open a new one"),
        ("ksh",
         (".profile",
          ),
         "add that line and log in again"),
    ],
)
def test_a_startup_file_that_cannot_be_written_is_left_to_the_user(
    shell: str,
    blocked: tuple[str,
                   ...],
    advice: str,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    for name in blocked:
        (home / name).symlink_to(NOWHERE)

    programs = {"git": GIT, "uv": None}
    finished = _install(tmp_path, programs, login_shell = f"/usr/bin/{shell}")
    line = _path_line(shell, home / ".local" / "bin")

    assert finished.returncode == 0, finished.stderr
    for name in blocked:
        assert f"cannot write to {home / name}" in finished.stderr
    assert f"Add this line to it yourself:  {line}\n" in finished.stderr
    assert f"does not find {COMMAND} yet; {advice}" in finished.stderr


@pytest.mark.parametrize(
    ("caller",
     "folder",
     "hint"),
    [
        (
            {
                "SUDO_USER": "newcomer"
            },
            "home/bin",
            f"{COMMAND} is installed for owner only; to use it as newcomer, "
            "run the installer again without sudo\n"
            f"  ! if a terminal of owner does not find {COMMAND}, run:",
        ),
        (
            {
                "DOAS_USER": "newcomer"
            },
            "home",
            f"{COMMAND} is installed for owner only; to use it as newcomer, "
            "run the installer again without doas\n"
            f"  ! if a terminal of owner does not find {COMMAND}, run:",
        ),
        (
            {
                "SUDO_USER": "newcomer"
            },
            "tools",
            f"if your terminal does not find {COMMAND}, run:",
        ),
        (
            {
                "SUDO_USER": "owner"
            },
            "home/bin",
            f"this terminal does not find {COMMAND} yet; open a new one, or run:",
        ),
    ],
    ids = ["sudo",
           "doas",
           "sudo-outside-the-home",
           "sudo-as-oneself"],
)
def test_the_installer_says_who_finds_the_command_after_sudo(
    caller: dict[str,
                 str],
    folder: str,
    hint: str,
    tmp_path: Path,
) -> None:
    chosen = tmp_path / folder

    finished = _install(
        tmp_path,
        {"git": GIT},
        "--prefix",
        str(chosen),
        variables = caller,
    )
    line = _path_line("bash", chosen)

    assert finished.returncode == 0, finished.stderr
    assert f"  {COMMAND} is ready.\n\n  ! {hint}\n\n      {line}\n" in finished.stderr


def test_after_sudo_the_installer_names_an_older_command(tmp_path: Path) -> None:
    older = tmp_path / "bin" / COMMAND
    programs = {"git": GIT, COMMAND: ALLOWS_EVERYTHING}
    variables = {"SUDO_USER": "newcomer"}

    finished = _install(tmp_path, programs, "--prefix", "tools", variables = variables)
    told = f"if your terminal does not find {COMMAND} or still runs {older}, run:"

    assert told in finished.stderr


def _install_beside(
    tmp_path: Path,
    copy: Path,
    folder: str,
    caller: Mapping[str,
                    str],
    user: str = ROOT,
) -> str:
    """
    Install to a folder while newcomer has a copy, and return what was said
    """
    copy.parent.mkdir(parents = True)
    copy.write_text(ALLOWS_EVERYTHING)
    copy.chmod(0o755)
    programs = {"git": GIT, "id": user, "getent": GETENT, "chmod": WORKS}

    finished = _install(tmp_path, programs, "--prefix", folder, variables = caller)

    assert finished.returncode == 0, finished.stderr
    return finished.stderr


@pytest.mark.parametrize(
    ("variable",
     "folder"),
    [("SUDO_USER",
      ".local"),
     ("DOAS_USER",
      f".{COMMAND}")],
)
def test_a_copy_that_the_caller_keeps_is_named_after_sudo(
    variable: str,
    folder: str,
    tmp_path: Path,
) -> None:
    copy = tmp_path / "newcomer" / folder / "bin" / COMMAND

    said = _install_beside(tmp_path, copy, "tools", {variable: "newcomer"})
    hint = f"is ready.\n\n  ! if your terminal still runs {copy}, delete that file\n"

    assert hint in said


@pytest.mark.parametrize(
    ("user",
     "caller",
     "copy",
     "folder"),
    [
        (ROOT,
         "newcomer",
         "bin",
         "tools"),
        (ROOT,
         "newcomer",
         ".local/bin",
         "newcomer/.local/bin"),
        (ROOT,
         "newcomer",
         ".local/bin",
         "home/bin"),
        (ROOT,
         "stranger",
         ".local/bin",
         "tools"),
        (ROOT,
         "",
         ".local/bin",
         "tools"),
        (SOMEBODY,
         "newcomer",
         ".local/bin",
         "tools"),
    ],
    ids = [
        "in-a-folder-of-ones-own",
        "the-new-one",
        "beside-one-for-root",
        "of-somebody-unknown",
        "without-sudo",
        "beside-one-for-somebody",
    ],
)
def test_no_other_copy_is_named_after_sudo(
    user: str,
    caller: str,
    copy: str,
    folder: str,
    tmp_path: Path,
) -> None:
    older = tmp_path / "newcomer" / copy / COMMAND

    said = _install_beside(tmp_path, older, folder, {"SUDO_USER": caller}, user)

    assert "delete that file" not in said


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "variables",
     "option"),
    [
        (
            ROOT,
            {
                "SUDO_USER": Path(OF_SOMEBODY_ELSE).owner()
            },
            ("--prefix",
             OF_SOMEBODY_ELSE),
        ),
        (SOMEBODY,
         {
             "SUDO_USER": "newcomer",
             "HOME": OF_SOMEBODY_ELSE
         },
         ()),
        (
            SOMEBODY,
            {
                "DOAS_USER": "newcomer",
                "HOME": OF_SOMEBODY_ELSE
            },
            ("--prefix=~",
             ),
        ),
    ],
    ids = ["a-folder",
           "below-the-home",
           "the-home"],
)
def test_nothing_is_put_into_a_folder_of_whoever_typed_sudo(
    user: str,
    variables: dict[str,
                    str],
    option: tuple[str,
                  ...],
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "id": user}
    tool = "sudo" if "SUDO_USER" in variables else "doas"
    caller = variables[f"{tool.upper()}_USER"]

    finished = _install(tmp_path, programs, *option, variables = variables)
    advice, last = _complaints(finished)

    assert finished.returncode == 1
    assert advice.startswith(f"run this as {caller}, without {tool}; it asks")
    assert last == FAILED


@pytest.mark.parametrize(
    ("owner",
     "tool",
     "caller",
     "advice"),
    [
        ("root",
         "sudo",
         "",
         "root; run this with sudo or choose"),
        ("root",
         "doas",
         "",
         "root; run this with doas or choose"),
        ("root",
         "",
         "",
         "root; run this as root or choose"),
        ("deploy",
         "sudo",
         "",
         "deploy; run this with sudo -u deploy or choose"),
        ("deploy",
         "",
         "",
         "deploy; run this as deploy or choose"),
        ("deploy",
         "",
         "SUDO_USER",
         "deploy; run this with sudo -u deploy or choose"),
        ("deploy",
         "",
         "DOAS_USER",
         "deploy; run this with doas -u deploy or choose"),
        ("UNKNOWN",
         "sudo",
         "",
         "somebody without a name on this system; choose"),
        (
            "UNKNOWN",
            "sudo",
            "SUDO_USER",
            "somebody without a name on this system; choose",
        ),
    ],
)
def test_the_installer_says_at_once_who_can_write_to_a_folder(
    owner: str,
    tool: str,
    caller: str,
    advice: str,
    tmp_path: Path,
) -> None:
    folder = tmp_path / "theirs" / "new"
    programs: dict[str,
                   str | None] = {
                       "id": ROOT if caller else SOMEBODY,
                       "stat": STAT,
                       "sudo": None
                   }
    variables = {"OWNER": owner, **_leave_to_somebody_else(folder.parent)}
    if tool:
        programs[tool] = AS_ROOT
    if caller:
        variables[caller] = "newcomer"

    finished = _install(
        tmp_path,
        programs,
        "--prefix",
        str(folder),
        variables = variables,
        first = SEVERAL_OWNERS,
    )
    told = f"{folder} belongs to {advice} another directory with --prefix"

    assert finished.returncode == 1
    assert _complaints(finished) == [told, FAILED]
    assert list((tmp_path / "home").iterdir()) == []


@needs_folders_of_somebody_else
def test_a_link_leads_to_the_owner_of_the_folder(tmp_path: Path) -> None:
    link, owner = tmp_path / "link", Path(OF_SOMEBODY_ELSE).owner()
    link.symlink_to(OF_SOMEBODY_ELSE)
    caller = {"SUDO_USER": "newcomer"}

    finished = _install(tmp_path, {"id": ROOT}, "--prefix", "link", variables = caller)
    told = f"{link} belongs to {owner}; run this with sudo"

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(told)


@needs_folders_of_somebody_else
def test_the_owner_of_a_folder_is_found_on_macos(tmp_path: Path) -> None:
    programs = {"id": ROOT, "stat": STAT_OF_MACOS}
    caller = {"SUDO_USER": "newcomer"}

    finished = _install(
        tmp_path,
        programs,
        "--prefix",
        OF_SOMEBODY_ELSE,
        variables = caller,
    )

    assert "belongs to deploy; run this with sudo -u deploy" in finished.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "folder",
    [OF_SOMEBODY_ELSE,
     f"{OF_SOMEBODY_ELSE}/not/there/yet"],
)
def test_whoever_is_not_root_is_told_who_can_write_to_a_folder(
    folder: str,
    tmp_path: Path,
) -> None:
    owner = Path(OF_SOMEBODY_ELSE).owner()
    variables = {"SUDO_USER": "newcomer"}

    finished = _install(
        tmp_path,
        {"sudo": None},
        "--prefix",
        folder,
        variables = variables,
    )
    told = f"{folder} belongs to {owner}; run this as {owner} or choose"

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith(told)


@pytest.mark.parametrize(
    ("typed",
     "theirs",
     "whose",
     "needed"),
    [
        ("",
         [".local/bin"],
         "root",
         [".local/bin"]),
        (f'bash "{INSTALLER}"',
         [".cache"],
         "root",
         [".cache"]),
        (
            "",
            [f".cache/{COMMAND}",
             ".local"],
            "root",
            [".local",
             f".cache/{COMMAND}"],
        ),
        (
            "",
            [".local",
             ".local/bin",
             ".cache",
             f".cache/{COMMAND}"],
            "root",
            [".local",
             ".cache"],
        ),
        (
            "",
            [".cache/uv",
             ".local/share/uv"],
            "root",
            [".cache/uv",
             ".local/share/uv"],
        ),
        (
            "",
            [f".cache/{COMMAND}/.git/objects/.theirs"],
            "somebody else",
            [f".cache/{COMMAND}"],
        ),
    ],
    ids = [
        "for-the-command",
        "for-the-build",
        "two",
        "with-others-in-them",
        "of-uv",
        "where-git-writes",
    ],
)
def test_one_command_gives_back_the_folders_that_are_needed(
    typed: str,
    theirs: list[str],
    whose: str,
    needed: list[str],
    tmp_path: Path,
) -> None:
    machine = tmp_path / "my machine"
    home = machine / "home"

    finished = _install(
        machine,
        {
            "git": GIT,
            "stat": STAT
        },
        "--with-source",
        variables = _leave_to_somebody_else(*(home / folder for folder in theirs)),
        typed = typed,
        first = SEVERAL_OWNERS,
    )
    [(said, command)] = GIVE_BACK.findall(_complaints(finished)[0])
    folders = [str(home / folder) for folder in needed]

    assert finished.returncode == 1
    assert said == whose
    assert shlex.split(command) == ["sudo", "chown", "-R", "owner", *folders]
    assert "clon" not in finished.stderr


@pytest.mark.parametrize(
    ("owner",
     "tools",
     "whose",
     "as_root"),
    [
        ("root",
         {
             "sudo": None,
             "doas": AS_ROOT
         },
         "root",
         "doas"),
        ("root",
         {
             "sudo": None
         },
         "root",
         "as root:"),
        ("UNKNOWN",
         {},
         "somebody else",
         "sudo"),
    ],
    ids = ["doas",
           "neither",
           "without-a-name"],
)
def test_the_command_says_whose_the_folders_are_and_who_gives_them_back(
    owner: str,
    tools: dict[str,
                str | None],
    whose: str,
    as_root: str,
    tmp_path: Path,
) -> None:
    folder = tmp_path / "home" / ".local"
    variables = {"OWNER": owner, **_leave_to_somebody_else(folder)}

    finished = _install(
        tmp_path,
        {
            **tools,
            "stat": STAT
        },
        variables = variables,
        first = SEVERAL_OWNERS,
    )
    [said] = GIVE_BACK.findall(_complaints(finished)[0])

    assert said == (whose, f"{as_root} chown -R owner {folder}")


@pytest.mark.parametrize(
    ("typed",
     "options",
     "variable",
     "folder"),
    [
        (f'bash "{INSTALLER}" --with-source',
         [],
         "THEIRS",
         CLONE),
        ("",
         [],
         "THEIRS",
         CLONE),
        (
            "",
            ["--with-source"],
            "THEIRS",
            CLONE / PROJECT_IN_CLONE / "of-a-container",
        ),
        ("",
         ["--with-source"],
         "THEIRS",
         "home/.cache/other"),
        ("",
         [],
         "THEIRS",
         "home/.config/uv"),
        ("",
         [],
         "SHARED",
         "home/.cache"),
    ],
    ids = [
        "a-clone-started-in-another-one",
        "a-clone-that-nobody-asked-for",
        "what-a-container-leaves-in-the-clone",
        "a-neighbor-in-the-cache",
        "the-settings-of-uv",
        "one-that-others-share",
    ],
)
def test_a_folder_that_the_installer_can_do_without_does_not_stop_it(
    typed: str,
    options: list[str],
    variable: str,
    folder: str | Path,
    tmp_path: Path,
) -> None:
    _install(tmp_path, {"git": GIT}, "--with-source")
    git = tmp_path / CLONE / ".git"
    git.mkdir()
    (git / "read-only").touch(mode = 0o400)
    (git / "link").symlink_to(OF_SOMEBODY_ELSE)
    (tmp_path / folder).mkdir(parents = True, exist_ok = True)

    finished = _install(
        tmp_path,
        {
            "git": GIT,
            "stat": STAT
        },
        *options,
        variables = {variable: str(tmp_path / folder)},
        typed = typed,
        first = SEVERAL_OWNERS,
    )

    assert finished.returncode == 0, finished.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("variable",
     "complaint"),
    [
        (
            "NOT_SANDBOXED_INSTALL_DIR",
            "cannot write to {link}; choose another directory with --prefix",
        ),
        (
            "XDG_CACHE_HOME",
            "cannot write to {link}; "
            "give the folder back to your user or set XDG_CACHE_HOME",
        ),
    ],
)
def test_a_link_to_a_folder_of_somebody_else_is_no_part_of_the_home(
    variable: str,
    complaint: str,
    tmp_path: Path,
) -> None:
    link = tmp_path / "home" / "link"
    link.parent.mkdir()
    link.symlink_to(OF_SOMEBODY_ELSE)
    programs = {"git": GIT, "sudo": None}

    finished = _install(tmp_path, programs, variables = {variable: str(link)})
    told = complaint.format(link = link)

    assert finished.returncode == 1
    assert _complaints(finished) == [told, FAILED]


def test_nobody_is_told_to_use_sudo_because_the_home_is_not_theirs(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"

    finished = _install(
        tmp_path,
        {
            "git": GIT,
            "stat": STAT
        },
        variables = _leave_to_somebody_else(home),
        first = SEVERAL_OWNERS,
    )
    told = f"cannot write to {home}/.local/bin; choose another directory with --prefix"

    assert finished.returncode == 1
    assert _complaints(finished) == [told, FAILED]


@pytest.mark.parametrize("theirs", [COMMAND, "uv"])
def test_one_command_also_gives_back_the_files_in_the_folders_of_uv(
    theirs: str,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    folders = {home / ".cache" / "uv", home / ".local" / "share" / "uv"}
    for folder in folders:
        (folder / "of-somebody").mkdir(parents = True)
    whole = home / ".cache" / theirs

    finished = _install(
        tmp_path,
        {
            "id": SOMEBODY_WHO_OWNS_NOTHING,
            "stat": STAT
        },
        "--with-source",
        variables = _leave_to_somebody_else(whole),
        first = SEVERAL_OWNERS,
    )
    [said] = GIVE_BACK.findall(_complaints(finished)[0])
    needed = " ".join(map(str, sorted({whole, *folders})))

    assert said == ("root", f"sudo chown -R owner {needed}")


def test_the_command_is_shown_in_the_color_of_an_error(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cache" / "uv" / "of-somebody").mkdir(parents = True)

    shown = _run_instead_of_installing(
        tmp_path,
        'RED="<" RESET=">"; (main) </dev/null 2>&1 || true',
        {
            "id": SOMEBODY_WHO_OWNS_NOTHING,
            "stat": STAT
        },
        variables = _leave_to_somebody_else(home / ".local"),
        first = SEVERAL_OWNERS,
    )
    command = f"sudo chown -R owner {home}/.local {home}/.cache/uv"
    [line] = [line for line in shown.splitlines() if "chown" in line]

    assert re.fullmatch(f"  <x [^<>]+  {re.escape(command)}>", line)


def test_the_cache_is_needed_even_where_uv_has_one_of_its_own(tmp_path: Path) -> None:
    cache = tmp_path / "home" / ".cache"
    variables = {
        "UV_CACHE_DIR": str(tmp_path / "of-uv"),
        **_leave_to_somebody_else(cache),
    }

    finished = _install(
        tmp_path,
        {"stat": STAT},
        variables = variables,
        first = SEVERAL_OWNERS,
    )
    [said] = GIVE_BACK.findall(_complaints(finished)[0])

    assert said == ("root", f"sudo chown -R owner {cache}")


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("tools",
     "as_root"),
    [
        ({
            "sudo": AS_ROOT
        },
         "sudo"),
        ({
            "sudo": None,
            "doas": AS_ROOT
        },
         "doas"),
        ({
            "sudo": None
        },
         "as root:"),
    ],
    ids = ["sudo",
           "doas",
           "neither"],
)
def test_files_of_somebody_else_are_named_when_uv_fails(
    tools: dict[str,
                str | None],
    as_root: str,
    tmp_path: Path,
) -> None:
    machine = tmp_path / "my machine"
    folders = [
        machine / "home" / ".cache" / "uv",
        machine / "home" / ".local" / "share" / "uv",
    ]
    for folder in folders:
        (folder / "of-somebody").mkdir(parents = True)
    programs = {
        **tools,
        "git": GIT,
        "id": SOMEBODY_WHO_OWNS_NOTHING,
        "uv": UV_THAT_CANNOT_INSTALL,
    }

    finished = _install(machine, programs, "--with-source")
    complaint, _ = _complaints(finished)
    [(whose, command)] = GIVE_BACK.findall(complaint)
    expected = [*as_root.split(), "chown", "-R", "owner", *map(str, folders)]

    assert finished.returncode == 1
    assert complaint.startswith(f"uv could not install {COMMAND}; parts of your")
    assert whose == "somebody else"
    assert shlex.split(command) == expected


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("variable",
     "name"),
    [
        ("UV_CACHE_DIR",
         "elsewhere"),
        ("UV_TOOL_DIR",
         "elsewhere"),
        ("UV_PYTHON_INSTALL_DIR",
         "elsewhere"),
        ("XDG_DATA_HOME",
         "elsewhere/uv"),
    ],
)
def test_a_folder_that_uv_was_told_to_use_is_named_too(
    variable: str,
    name: str,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    (home / name / "of-somebody").mkdir(parents = True)
    programs = {
        "git": GIT,
        "id": SOMEBODY_WHO_OWNS_NOTHING,
        "uv": UV_THAT_CANNOT_INSTALL,
    }
    variables = {variable: str(home / "elsewhere")}

    finished = _install(tmp_path, programs, variables = variables)
    [(_, command)] = GIVE_BACK.findall(_complaints(finished)[0])

    assert str(home / name) in shlex.split(command)


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "cache"),
    [
        (SOMEBODY,
         "home/.cache/uv"),
        (SOMEBODY_WHO_OWNS_NOTHING,
         "shared/uv"),
        (ROOT,
         "home/.cache/uv"),
    ],
    ids = ["ones-own",
           "outside-the-home",
           "root"],
)
def test_nothing_has_to_be_given_back_when_uv_fails_over_something_else(
    user: str,
    cache: str,
    tmp_path: Path,
) -> None:
    (tmp_path / cache / "of-somebody").mkdir(parents = True)

    finished = _install(
        tmp_path,
        {
            "git": GIT,
            "id": user,
            "uv": UV_THAT_CANNOT_INSTALL
        },
        variables = {
            "UV_CACHE_DIR": str(tmp_path / cache),
            "XDG_DATA_HOME": str(tmp_path / "data"),
        },
    )

    assert _complaints(finished) == [f"uv could not install {COMMAND}", FAILED]


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "name"),
    [
        (SOMEBODY_FROM_A_DOMAIN,
         r"CORP\jane"),
        (SOMEBODY_WITHOUT_A_NAME,
         str(os.geteuid() + 1)),
    ],
    ids = ["from-a-domain",
           "without-a-name"],
)
@pytest.mark.parametrize("theirs", [COMMAND, "uv/files"], ids = ["clone", "uv"])
def test_the_command_names_whoever_gets_the_folders_back(
    theirs: str,
    user: str,
    name: str,
    tmp_path: Path,
) -> None:
    folder = tmp_path / "home" / ".cache" / theirs
    programs = {
        "git": GIT,
        "id": user,
        "stat": STAT,
        "uv": UV_THAT_CANNOT_INSTALL,
    }

    finished = _install(
        tmp_path,
        programs,
        "--with-source",
        variables = _leave_to_somebody_else(folder),
        first = SEVERAL_OWNERS,
    )
    [(_, command)] = GIVE_BACK.findall(_complaints(finished)[0])
    before_the_folders, *_ = command.split(f" {tmp_path}", 1)

    assert shlex.split(before_the_folders) == ["sudo", "chown", "-R", name]


def test_files_of_somebody_else_do_not_matter_while_uv_works(tmp_path: Path) -> None:
    (tmp_path / "home" / ".cache" / "uv" / "of-somebody").mkdir(parents = True)
    programs = {"git": GIT, "id": SOMEBODY_WHO_OWNS_NOTHING}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "caller",
     "stays"),
    [
        (ROOT,
         "SUDO_USER",
         False),
        (SOMEBODY,
         "DOAS_USER",
         False),
        (ROOT,
         "USER",
         True),
        (SOMEBODY,
         "USER",
         True),
    ],
    ids = ["sudo-to-root",
           "doas-to-somebody",
           "root",
           "somebody"],
)
def test_a_home_that_sudo_kept_is_left_for_ones_own(
    user: str,
    caller: str,
    stays: bool,
    tmp_path: Path,
) -> None:
    variables = {"HOME": OF_SOMEBODY_ELSE, caller: "newcomer"}
    home = OF_SOMEBODY_ELSE if stays else _in_a_new_bash("unset HOME; echo ~")

    used = _folders_in_use(tmp_path, user, variables)

    assert used == {
        "CACHE_DIR": f"{home}/.cache",
        "CONFIG_DIR": f"{home}/.config",
        "HOME": home,
    }


@pytest.mark.parametrize("before", ["unset HOME", "export HOME="])
def test_the_home_is_found_where_nothing_names_it(before: str, tmp_path: Path) -> None:
    home = _in_a_new_bash("unset HOME; echo ~")

    shown = _run_instead_of_installing(
        tmp_path,
        'env | grep ^HOME=; echo "$CACHE_DIR|$CONFIG_DIR|$INSTALL_DIR"',
        {},
        variables = {},
        first = before,
    )

    assert shown == f"HOME={home}\n{home}/.cache|{home}/.config|{home}/.local/bin\n"


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "caller",
     "parent",
     "stay"),
    [
        (ROOT,
         "SUDO_USER",
         OF_SOMEBODY_ELSE,
         False),
        (SOMEBODY,
         "DOAS_USER",
         OF_SOMEBODY_ELSE,
         False),
        (ROOT,
         "USER",
         OF_SOMEBODY_ELSE,
         False),
        (SOMEBODY,
         "USER",
         OF_SOMEBODY_ELSE,
         True),
        (ROOT,
         "SUDO_USER",
         ".",
         True),
    ],
    ids = [
        "sudo-to-root",
        "doas-to-somebody",
        "su-to-root",
        "somebody",
        "ones-own-folders",
    ],
)
def test_the_folders_of_somebody_else_are_left_for_those_of_the_home(
    user: str,
    caller: str,
    parent: str,
    stay: bool,
    tmp_path: Path,
) -> None:
    home = str(tmp_path / "home")
    folder = str(tmp_path / parent / "not" / "there" / "yet")
    folders = dict.fromkeys(FOLDER_VARIABLES, folder)
    if stay:
        expected = {"CACHE_DIR": folder, "CONFIG_DIR": folder, **folders}
    else:
        expected = {"CACHE_DIR": f"{home}/.cache", "CONFIG_DIR": f"{home}/.config"}

    used = _folders_in_use(tmp_path, user, {**folders, caller: "newcomer"})

    assert used == {"HOME": home, **expected}


@pytest.mark.parametrize(
    ("user",
     "folder",
     "kept_in"),
    [
        (ROOT,
         "tools",
         "/usr/local/share/uv/tools|/usr/local/share/uv/python"),
        (ROOT,
         "home/bin",
         "|"),
        (SOMEBODY,
         "tools",
         "|"),
    ],
    ids = ["root",
           "root-in-its-home",
           "somebody-else"],
)
def test_root_keeps_what_everybody_uses_outside_its_home(
    user: str,
    folder: str,
    kept_in: str,
    tmp_path: Path,
) -> None:
    programs = {
        "git": GIT,
        "id": user,
        "uv": UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS,
        "chmod": WORKS,
    }

    finished = _install(tmp_path, programs, "--prefix", str(tmp_path / folder))

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / "home" / "kept-in").read_text() == f"{kept_in}\n"
    assert ("installing for everybody" in finished.stderr) is (kept_in != "|")


def test_root_may_name_the_folders_for_what_everybody_uses(tmp_path: Path) -> None:
    tools, pythons = str(tmp_path / "tools"), str(tmp_path / "pythons")
    programs = {
        "git": GIT,
        "id": ROOT,
        "uv": UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS,
        "chmod": WORKS,
    }
    variables = {"UV_TOOL_DIR": tools, "UV_PYTHON_INSTALL_DIR": pythons}

    finished = _install(
        tmp_path,
        programs,
        "--prefix",
        "commands",
        variables = variables,
    )

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / "home" / "kept-in").read_text() == f"{tools}|{pythons}\n"


def test_what_root_installs_for_everybody_can_be_read_by_everybody(
    tmp_path: Path,
) -> None:
    programs = {"id": ROOT, "uv": UV_THAT_KEEPS_THE_TOOL_TO_ITSELF}
    installed = tmp_path / "shared" / COMMAND

    finished = _install(
        tmp_path,
        programs,
        variables = {"UV_TOOL_DIR": str(installed.parent)},
        typed = f'umask 077; bash "{INSTALLER}" --prefix everybody/bin',
    )

    assert finished.returncode == 0, finished.stderr
    for folder in (tmp_path / "everybody" / "bin", installed, installed / "bin"):
        assert folder.stat().st_mode & 0o777 == 0o755
    assert (installed / "code.py").stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize(
    "typed",
    [
        f'cd "{PROJECT.parent}" && bash "{PROJECT.name}/install.sh"',
        f'cd "{PROJECT}" && bash < install.sh',
        f'cd "{PROJECT}" && bash "$HOME/install.sh"',
    ],
    ids = ["by-its-path",
           "piped-inside",
           "saved-elsewhere"],
)
def test_a_clone_installs_what_is_in_it(typed: str, tmp_path: Path) -> None:
    saved = {"install.sh": INSTALLER.read_text()}

    finished = _install(
        tmp_path,
        {},
        dotfiles = saved,
        variables = {"CDPATH": "."},
        typed = typed,
    )
    log = (tmp_path / "bin" / "uv.log").read_text()
    [source] = re.findall(rf"--from (.+) {COMMAND}$", log, re.M)

    assert finished.returncode == 0, finished.stderr
    assert Path(source).resolve() == PROJECT.resolve()


@needs_folders_of_somebody_else
def test_the_installer_works_in_a_folder_whose_path_cannot_be_opened(
    tmp_path: Path,
) -> None:
    typed = f"""mkdir -p closed/clone && cd closed/clone
cp "{INSTALLER}" "{PROJECT}/pyproject.toml" . && chmod 0 ..
bash ./install.sh --with-source; status=$?
chmod 700 ..; exit $status"""

    finished = _install(tmp_path, {"git": GIT}, typed = typed)

    assert finished.returncode == 0, finished.stderr
    assert f"from {tmp_path / CLONE / PROJECT_IN_CLONE}\n" in finished.stderr


@pytest.mark.parametrize("folder", ["C#", "one; two"])
def test_a_clone_may_be_in_a_folder_whose_name_uv_would_cut(
    folder: str,
    tmp_path: Path,
) -> None:
    for clone in ("one", "another"):
        project = tmp_path / folder / clone
        project.mkdir(parents = True)
        for name in ("install.sh", "pyproject.toml"):
            shutil.copy(PROJECT / name, project)

        finished = _install(
            tmp_path,
            {"uv": UV_THAT_REMEMBERS_THE_SOURCE},
            typed = f'bash "{project}/install.sh"',
        )
        remembered = Path((tmp_path / "home" / "source").read_text())

        assert finished.returncode == 0, finished.stderr
        assert f"installing {COMMAND} from {project}\n" in finished.stderr
        assert remembered.resolve() == project.resolve()


def test_an_older_build_that_uv_still_has_is_not_installed(tmp_path: Path) -> None:
    programs = {
        "git": GIT,
        "uv": UV_WITH_AN_OLDER_BUILD,
        "older-build": ALLOWS_EVERYTHING,
    }

    finished = _install(tmp_path, programs, "--with-source")

    assert finished.returncode == 0, finished.stderr


def test_with_source_leaves_a_clone_with_the_benchmark(tmp_path: Path) -> None:
    cache = tmp_path / "my cache"

    finished = _install(
        tmp_path,
        {"git": GIT},
        "--with-source",
        variables = {"XDG_CACHE_HOME": str(cache)},
    )
    [enter] = re.findall(r"(cd .+) && uv run python -m bench", finished.stderr)

    assert "bench" in _in_a_new_bash(f"{enter} && ls").split()
    assert [kept.name for kept in cache.iterdir()] == [COMMAND]


@pytest.mark.parametrize("caller", [{}, {"SUDO_USER": "newcomer"}], ids = ["", "sudo"])
def test_a_relative_cache_folder_starts_where_the_user_is(
    caller: dict[str,
                 str],
    tmp_path: Path,
) -> None:
    variables = {"XDG_CACHE_HOME": "my cache", **caller}

    finished = _install(tmp_path, {"git": GIT}, "--with-source", variables = variables)
    kept = [folder.name for folder in (tmp_path / "my cache").iterdir()]

    assert finished.returncode == 0, finished.stderr
    assert re.search(r"cd /.+ && uv run python -m bench", finished.stderr)
    assert kept == [COMMAND]


@pytest.mark.parametrize("caller", [{}, {"SUDO_USER": "newcomer"}], ids = ["", "sudo"])
def test_the_command_for_the_source_installs_to_the_same_folder(
    caller: dict[str,
                 str],
    tmp_path: Path,
) -> None:
    finished = _install(
        tmp_path,
        {"git": GIT},
        "--prefix",
        "my tools",
        variables = caller,
    )
    [(address, options)] = PIPED_INSTALLER.findall(finished.stderr)

    finished = _install(tmp_path, {"git": GIT}, *shlex.split(options))

    assert address == f"{RAW_FILES}/{PROJECT_IN_CLONE}/install.sh"
    assert finished.returncode == 0, finished.stderr
    assert "&& uv run python -m bench" in finished.stderr
    assert (tmp_path / "my tools" / COMMAND).exists()
    assert not (tmp_path / "home" / ".local" / "bin").exists()


@pytest.mark.parametrize("caller", ["SUDO_USER", "DOAS_USER"])
def test_the_command_for_the_source_needs_no_root_after_sudo(
    caller: str,
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "id": ROOT, "chmod": WORKS}
    variables = {caller: "newcomer"}

    finished = _install(tmp_path, programs, "--prefix", "tools", variables = variables)

    assert finished.returncode == 0, finished.stderr
    assert "| bash -s -- --with-source\n" in finished.stderr


@pytest.mark.parametrize("caller", ["SUDO_USER", "DOAS_USER"])
def test_a_clone_that_belongs_to_root_is_not_shown_to_somebody_else(
    caller: str,
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "id": ROOT, "just": WORKS, "docker": WORKS}
    variables = {caller: "newcomer"}

    finished = _install(tmp_path, programs, "--with-source", variables = variables)

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / CLONE / PROJECT_IN_CLONE / "bench").exists()
    assert _commands_shown(finished) == {}
    assert "need a clone of your own:\n    curl " in finished.stderr


@pytest.mark.parametrize(
    ("user",
     "variables"),
    [
        (SOMEBODY,
         {
             "SUDO_USER": "newcomer"
         }),
        (SOMEBODY,
         {
             "DOAS_USER": "newcomer"
         }),
        (ROOT,
         {}),
        (ROOT,
         {
             "SUDO_USER": "root"
         }),
    ],
    ids = ["sudo-to-somebody",
           "doas-to-somebody",
           "root",
           "root-typing-sudo"],
)
def test_every_command_is_shown_in_a_clone_of_ones_own(
    user: str,
    variables: dict[str,
                    str],
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "id": user, "uv": None, "just": WORKS, "docker": WORKS}

    finished = _install(tmp_path, programs, "--with-source", variables = variables)

    assert finished.returncode == 0, finished.stderr
    assert _commands_shown(finished).keys() == {
        "benchmark",
        "docker arena",
        "dev commands",
    }


@pytest.mark.parametrize("caller", ["SUDO_USER", "DOAS_USER"])
@pytest.mark.parametrize(
    ("uv",
     "shown"),
    [(UV,
      {"benchmark",
       "dev commands"}),
     (None,
      set())],
    ids = ["uv-of-everybody",
           "uv-of-root"],
)
def test_after_sudo_a_command_is_shown_if_the_caller_can_use_it(
    uv: str | None,
    shown: set[str],
    caller: str,
    tmp_path: Path,
) -> None:
    programs = {"id": ROOT, "uv": uv, "just": WORKS, "docker": WORKS}

    finished = _install(
        tmp_path,
        programs,
        variables = {caller: "newcomer"},
        typed = f'bash "{INSTALLER}"',
    )
    commands = _commands_shown(finished)

    assert finished.returncode == 0, finished.stderr
    assert commands.keys() == shown
    for enter in commands.values():
        assert _in_a_new_bash(f"{enter} && pwd") == str(PROJECT)


@pytest.mark.parametrize(
    ("user",
     "folder",
     "has_it"),
    [
        (SOMEBODY,
         "/opt/tools",
         True),
        (ROOT,
         "/opt/tools",
         False),
        (ROOT,
         "/usr/local/bin",
         True),
    ],
    ids = ["ones-own",
           "of-root",
           "for-everybody"],
)
def test_a_new_terminal_only_has_the_path_of_whoever_opens_it(
    user: str,
    folder: str,
    has_it: bool,
    tmp_path: Path,
) -> None:
    show = """works_in_a_new_terminal_at ~ eval 'echo "$PATH" > path'"""

    _run_instead_of_installing(
        tmp_path,
        f'INSTALL_DIR="{folder}"; {show}',
        {"id": user},
        variables = {"SUDO_USER": "newcomer"},
    )
    path = (tmp_path / "home" / "path").read_text().strip().split(":")

    assert str(tmp_path / "bin") in path
    assert (folder in path) is has_it


@pytest.mark.parametrize(
    ("programs",
     "shown"),
    [
        ({},
         {"benchmark"}),
        ({
            "uv": None,
            "docker": WORKS
        },
         {"benchmark"}),
        ({
            "just": WORKS
        },
         {"benchmark",
          "dev commands"}),
        (
            {
                "just": WORKS,
                "docker": WORKS
            },
            {"benchmark",
             "docker arena",
             "dev commands"},
        ),
        (
            {
                "just": WORKS,
                "docker": DOCKER_WITHOUT_COMPOSE
            },
            {"benchmark",
             "dev commands"},
        ),
        (
            {
                "just": WORKS,
                "docker": DOCKER_OF_SOMEBODY_ELSE
            },
            {"benchmark",
             "dev commands"},
        ),
        ({
            "just": ONLY_ELSEWHERE,
            "docker": WORKS
        },
         {"benchmark"}),
        (
            {
                "uv": UV_BEFORE_PYTHON_3_14,
                "just": WORKS,
                "docker": WORKS
            },
            {"docker arena"},
        ),
        (
            {
                "uv": UV.replace("#!/bin/sh\n",
                                 ONLY_ELSEWHERE),
                "just": WORKS,
                "docker": WORKS,
            },
            {"docker arena"},
        ),
    ],
    ids = [
        "uv",
        "uv-that-was-missing",
        "just",
        "just-and-docker",
        "docker-without-compose",
        "docker-of-somebody-else",
        "just-elsewhere",
        "old-uv",
        "uv-elsewhere",
    ],
)
def test_a_command_is_only_shown_where_it_can_run(
    programs: dict[str,
                   str | None],
    shown: set[str],
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {"git": GIT, **programs}, "--with-source")

    assert finished.returncode == 0, finished.stderr
    assert _commands_shown(finished).keys() == shown


def test_the_benchmark_is_not_shown_when_an_old_uv_comes_first(tmp_path: Path) -> None:
    _install(tmp_path, {"git": GIT, "uv": None})

    finished = _install(
        tmp_path,
        {
            "git": GIT,
            "uv": UV_BEFORE_PYTHON_3_14
        },
        "--with-source",
        on_path = (tmp_path / "home" / ".local" / "bin",
                   ),
    )

    assert finished.returncode == 0, finished.stderr
    assert "&& uv run" not in finished.stderr


def test_the_installer_says_what_a_command_needs_that_cannot_run(
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "uv": UV_BEFORE_PYTHON_3_14}
    arena = "Docker with Compose, not from snap, a user who may use it, and just"

    finished = _install(tmp_path, programs, "--with-source")
    needs = dict(re.findall(r"^  (\S.+?): +needs (.+), see", finished.stderr, re.M))

    assert needs == {"benchmark": "uv 0.9.0 or newer", "docker arena": arena}


def test_the_arena_is_not_shown_with_the_docker_of_snap(tmp_path: Path) -> None:
    folder = tmp_path / "snap" / "bin"
    folder.mkdir(parents = True)
    (folder / "docker").write_text(WORKS)
    (folder / "docker").chmod(0o755)
    programs = {"git": GIT, "just": WORKS}

    finished = _install(
        tmp_path,
        programs,
        "--with-source",
        on_path = (folder,
                   ),
    )

    assert finished.returncode == 0, finished.stderr
    assert _commands_shown(finished).keys() == {"benchmark", "dev commands"}


def test_a_clone_that_was_cut_off_is_made_again(tmp_path: Path) -> None:
    _install(tmp_path, {"git": GIT_THAT_IS_CUT_OFF}, "--with-source")
    finished = _install(tmp_path, {"git": GIT}, "--with-source")

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / CLONE / PROJECT_IN_CLONE / "bench").exists()
    assert not (tmp_path / CLONE / ANOTHER_PROJECT).exists()


def test_a_cached_clone_without_the_project_is_replaced(tmp_path: Path) -> None:
    (tmp_path / CLONE / ".git").mkdir(parents = True)

    finished = _install(tmp_path, {"git": GIT}, "--with-source")

    assert finished.returncode == 0, finished.stderr
    assert (tmp_path / CLONE / PROJECT_IN_CLONE / "bench").exists()


def test_a_repository_without_the_project_is_named(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT_WITHOUT_THE_PROJECT}, "--with-source")

    assert finished.returncode == 1
    assert _complaints(finished)[0].endswith(f".git has no {PROJECT_IN_CLONE}")


def test_a_clone_in_which_the_project_was_renamed_is_kept(tmp_path: Path) -> None:
    clone = tmp_path / CLONE
    settings = clone / PROJECT_IN_CLONE / "pyproject.toml"
    settings.parent.mkdir(parents = True)
    settings.write_text('name = "my-sandbox"\n')

    finished = _install(tmp_path, {"git": GIT}, "--with-source")
    [kept] = clone.parent.glob(f"{COMMAND}.*")

    assert finished.returncode == 0, finished.stderr
    assert f"{clone} is incomplete or was changed" in finished.stderr
    assert f"It is kept as {kept}, and a new clone takes its place" in finished.stderr
    assert "my-sandbox" in (kept / settings.relative_to(clone)).read_text()
    assert "my-sandbox" not in settings.read_text()


def test_a_clone_stays_in_its_place_until_there_is_a_new_one(tmp_path: Path) -> None:
    mine = tmp_path / CLONE / PROJECT_IN_CLONE / "my_rules.py"
    mine.parent.mkdir(parents = True)
    mine.touch()

    finished = _install(tmp_path, {"git": GIT_WITHOUT_A_NETWORK}, "--with-source")

    assert finished.returncode == 1
    assert mine.exists()


@pytest.mark.parametrize(
    "git",
    [
        GIT_THAT_CONVERTS_LINE_ENDS,
        GIT_THAT_ONLY_MAKES_WHOLE_CLONES,
        GIT_THAT_CANNOT_CHOOSE_FOLDERS,
    ],
    ids = ["sparse",
           "whole",
           "whole-after-sparse"],
)
def test_a_clone_gets_the_line_ends_of_the_repository(git: str, tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": git}, "--with-source")
    cloned = tmp_path / CLONE / PROJECT_IN_CLONE / "pyproject.toml"

    assert finished.returncode == 0, finished.stderr
    assert cloned.read_bytes() == b'name = "not-sandboxed"\n'


def test_a_clone_with_the_line_ends_of_windows_is_updated(tmp_path: Path) -> None:
    project = tmp_path / CLONE / PROJECT_IN_CLONE
    project.mkdir(parents = True)
    (project / "pyproject.toml").write_bytes(b'name = "not-sandboxed"\r\n')

    finished = _install(tmp_path, {"git": GIT}, "--with-source")

    assert finished.returncode == 0, finished.stderr
    assert f"updating cached clone at {tmp_path / CLONE}\n" in finished.stderr
    assert (project / "newer").exists()


def test_an_update_installs_what_is_new_in_the_repository(tmp_path: Path) -> None:
    installed = []
    for _ in range(2):
        finished = _install(tmp_path, {"git": GIT}, "--with-source")
        installed.append((tmp_path / "home" / "newer").exists())

        assert finished.returncode == 0, finished.stderr

    assert installed == [False, True]


def test_a_clone_that_git_cannot_update_is_installed_as_it_is(tmp_path: Path) -> None:
    _install(tmp_path, {"git": GIT}, "--with-source")
    finished = _install(tmp_path, {"git": GIT_THAT_CANNOT_PULL}, "--with-source")

    assert finished.returncode == 0, finished.stderr
    assert "pull failed; using existing clone" in finished.stderr


def test_temporary_files_are_kept_in_the_cache_and_removed(tmp_path: Path) -> None:
    _install(tmp_path, {"git": GIT})
    cache = tmp_path / "home" / ".cache"
    log = (tmp_path / "bin" / "uv.log").read_text().splitlines()

    assert {Path(line.split("|")[0]).parent for line in log} == {cache}
    assert list(cache.iterdir()) == []


def test_a_signal_does_not_stop_the_clean_up(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT, "rm": RM_THAT_A_SIGNAL_HITS})

    assert finished.returncode == 0, finished.stderr
    assert list((tmp_path / "home" / ".cache").iterdir()) == []


@pytest.mark.usefixtures("programs_hear_signals")
@pytest.mark.parametrize(
    ("sent",
     "status"),
    [("HUP",
      129),
     ("INT",
      130),
     ("TERM",
      143)],
)
def test_an_installer_that_is_stopped_twice_cleans_up(
    sent: str,
    status: int,
    tmp_path: Path,
) -> None:
    first = KEEP_HOME + SIGNAL_TWICE

    finished = _install(
        tmp_path,
        {"git": GIT},
        variables = {"SIGNAL": sent},
        first = first,
    )

    assert finished.returncode == status, finished.stderr
    assert _complaints(finished) == [FAILED]
    assert list((tmp_path / "home" / ".cache").iterdir()) == []


@pytest.mark.usefixtures("programs_hear_signals")
@pytest.mark.parametrize(
    ("missing",
     "too_far"),
    [
        (("git",
          ),
         CLONE),
        (("curl",
          "uv"),
         Path("home",
              ".local",
              "bin",
              "uv")),
    ],
    ids = ["git",
           "curl"],
)
def test_ctrl_c_stops_the_installer_when_the_package_manager_goes_on(
    missing: tuple[str,
                   ...],
    too_far: Path,
    tmp_path: Path,
) -> None:
    programs = {
        "git": GIT,
        "apt-get": APT_THAT_KEEPS_THE_CTRL_C_TO_ITSELF,
        **dict.fromkeys(missing),
    }

    finished = _install(tmp_path, programs, "--with-source")

    assert finished.returncode == 130, finished.stderr
    assert not (tmp_path / too_far).exists()


@pytest.mark.parametrize(
    ("programs",
     "variables"),
    [
        ({
            "sudo": None,
            "doas": AS_ROOT
        },
         {}),
        ({
            "sudo": AS_ROOT,
            "doas": FAILS
        },
         {}),
        ({
            "id": ROOT,
            "sudo": FAILS,
            "doas": FAILS
        },
         {
             "BY_ROOT": "yes"
         }),
    ],
    ids = ["doas",
           "sudo-and-doas",
           "root"],
)
def test_packages_are_installed_with_the_rights_of_root(
    programs: dict[str,
                   str | None],
    variables: dict[str,
                    str],
    tmp_path: Path,
) -> None:
    programs = {**programs, "apt-get": APT_THAT_WORKS}

    finished = _install(tmp_path, programs, variables = variables)

    assert finished.returncode == 0, finished.stderr


@pytest.mark.parametrize(
    ("manager",
     "called"),
    [
        ("dnf",
         "by root: yes, install -y"),
        ("pacman",
         "by root: yes, -S(yu)? --needed --noconfirm"),
        ("zypper",
         "by root: yes, install -y"),
        ("apk",
         "by root: yes, add"),
        ("brew",
         "by root: no, install"),
    ],
)
def test_git_comes_from_the_package_manager_that_is_there(
    manager: str,
    called: str,
    tmp_path: Path,
) -> None:
    finished = _install(tmp_path, {manager: ANY_PACKAGE_MANAGER})
    [call] = (tmp_path / "bin" / "package-manager.log").read_text().splitlines()

    assert finished.returncode == 0, finished.stderr
    assert re.fullmatch(f"{called} git ca-certificates", call)


def test_uv_is_found_when_data_is_kept_elsewhere(tmp_path: Path) -> None:
    data = {"XDG_DATA_HOME": str(tmp_path / "data" / "share")}

    finished = _install(tmp_path, {"git": GIT, "uv": None}, variables = data)

    assert finished.returncode == 0, finished.stderr


def test_a_uv_that_is_there_counts_though_its_installer_fails(tmp_path: Path) -> None:
    programs = {"git": GIT, "uv": None, "curl": UV_FROM_THE_WEB_WITH_AN_ERROR}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr


def test_wget_fetches_uv_where_there_is_no_curl(tmp_path: Path) -> None:
    programs = {"git": GIT, "uv": None, "curl": None, "wget": WGET}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr


@pytest.mark.parametrize("apt", [APT_THAT_WORKS, APT_WITH_A_BROKEN_PACKAGE])
@pytest.mark.parametrize(
    "missing",
    [("tar",
      ),
     ("gzip",
      ),
     ("curl",
      "git",
      "gzip",
      "tar")],
    ids = " and ".join,
)
def test_what_the_installer_of_uv_needs_comes_from_the_package_manager(
    missing: tuple[str,
                   ...],
    apt: str,
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "apt-get": apt, "uv": None, **dict.fromkeys(missing)}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr


@pytest.mark.parametrize("missing", ["tar", "gzip"])
def test_the_installer_says_when_it_cannot_unpack_uv(
    missing: str,
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "uv": None, missing: None, "apt-get": APT_THAT_FAILS}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith("could not install tar and gzip;")


def test_a_uv_that_is_there_needs_nothing_to_unpack_it(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT, "tar": None, "gzip": None})

    assert finished.returncode == 0, finished.stderr


def test_python_is_fetched_before_the_command_is_installed(tmp_path: Path) -> None:
    programs = {"git": GIT, "uv": UV_THAT_FETCHES_PYTHON_ONLY_ON_REQUEST}

    finished = _install(tmp_path, programs)

    assert finished.returncode == 0, finished.stderr


def test_the_python_of_uv_is_kept_off_the_path(tmp_path: Path) -> None:
    finished = _install(tmp_path, {"git": GIT})
    installed = tmp_path / "home" / ".local" / "bin"

    assert finished.returncode == 0, finished.stderr
    assert [there.name for there in installed.iterdir()] == [COMMAND]


@pytest.mark.parametrize("variables", [{}, {"UV_INSTALL_DIR": "bin"}])
def test_a_uv_that_is_too_old_for_the_python_is_left_as_it_is(
    variables: dict[str,
                    str],
    tmp_path: Path,
) -> None:
    programs = {"git": GIT, "uv": UV_BEFORE_PYTHON_3_14}
    folders = {name: str(tmp_path / folder) for name, folder in variables.items()}

    finished = _install(tmp_path, programs, variables = folders)
    uv, home = tmp_path / "bin" / "uv", tmp_path / "home"

    assert finished.returncode == 0, finished.stderr
    assert f"uv 0.9.0 or newer, which {uv} is not" in finished.stderr
    assert uv.read_text() == UV_BEFORE_PYTHON_3_14
    assert [there.name for there in (home / ".local" / "bin").iterdir()] == [COMMAND]
    assert list((home / ".cache").iterdir()) == []
    assert not (home / ".config").exists()


def test_a_uv_that_is_too_old_is_not_used_when_no_other_can_be_fetched(
    tmp_path: Path,
) -> None:
    programs = {
        "git": GIT,
        "uv": UV_BEFORE_PYTHON_3_14,
        "curl": CURL_WITHOUT_A_NETWORK,
    }

    finished = _install(tmp_path, programs)

    assert finished.returncode == 1
    assert _complaints(finished)[0].startswith("uv install failed")


@pytest.mark.parametrize(
    "version",
    [
        "0.9.0 (39b688653 2025-10-07)",
        "0.10.2",
        "1.0.0 (Homebrew 2027-01-05)",
    ],
)
def test_a_uv_that_has_the_python_is_used(version: str, tmp_path: Path) -> None:
    found = UV.replace("uv 0.11.29", f"uv {version}")

    finished = _install(tmp_path, {"git": GIT, "uv": found, "curl": None})

    assert finished.returncode == 0, finished.stderr
    assert ERROR_OF_THE_SHELL not in finished.stderr


def test_the_installer_names_the_first_uv_for_its_python() -> None:
    script = INSTALLER.read_text()
    [python] = re.findall(r'^PYTHON_VERSION="(.+)"$', script, re.M)

    assert f"FIRST_UV_WITH_PYTHON_{python.replace('.', '_')}=" in script


def test_the_files_of_a_test_are_kept_where_pytest_was_told_to(
    tmp_path: Path,
    pytestconfig: pytest.Config,
) -> None:
    if pytestconfig.getoption("basetemp") is not None:
        pytest.skip("--basetemp names the folder")

    assert Path(os.environ["PYTEST_DEBUG_TEMPROOT"]).resolve() in tmp_path.parents


def test_a_green_run_leaves_no_files_behind(tmp_path: Path) -> None:
    test = tmp_path / "test_green.py"
    test.write_text("def test_green(tmp_path): (tmp_path / 'left').touch()\n")
    options = ["-p", "no:cacheprovider", "-c", str(PROJECT / "pyproject.toml")]

    finished = subprocess.run(
        [sys.executable,
         "-m",
         "pytest",
         *options,
         test],
        env = os.environ | {"PYTEST_DEBUG_TEMPROOT": str(tmp_path)},
        capture_output = True,
        text = True,
        check = False,
        timeout = TIME_LIMIT,
    )

    assert finished.returncode == 0, finished.stdout
    assert list(tmp_path.rglob("left")) == []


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
