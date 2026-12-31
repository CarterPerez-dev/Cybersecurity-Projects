"""
©AngelaMos | 2026
test_installer.py

Tests for install.sh on a machine whose programs reach neither root nor the net

_bash() starts the script with a home and a PATH of its own. The PATH has a few
real tools and small scripts in place of uv, git, curl, sudo and the package
managers, which only write down what they are asked for.

Tests:
  A new shell of every kind finds dlp-scan, and the commands shown at the end run
  A clone that was cut off, changed or renamed is made again, updated or kept
  Folders and files of somebody else are named, with the command to get them back
  After sudo, nothing in the home of the caller belongs to root
  A run that is stopped cleans up, and an option of no use installs nothing

Connects to:
  install.sh - the script under test
  test_documented_commands.py - assert_exist() asks for the help of each command
"""

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.test_documented_commands import assert_exist


PROJECT_ROOT = Path(__file__).parents[1]
INSTALLER = PROJECT_ROOT / "install.sh"
SCANNER = Path(sys.executable).with_name("dlp-scan")
COMMAND_SHOWN = re.compile(r"(?:&&|:) +(dlp-scan .+)$", re.MULTILINE)
SAMPLE_SHOWN = re.compile(r"^ +(echo .+ && dlp-scan .+)$", re.MULTILINE)
EXPORT_LINE = 'export PATH="{folder}:$PATH"'
FISH_LINE = 'contains -- "{folder}" $PATH; or set -gx PATH "{folder}" $PATH'
NOWHERE = "/nowhere/to/be/found"
ERROR_OF_THE_SHELL = ": line "
TIME_LIMIT = 60
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
LAST_LINE = "main </dev/null\n"
SHOW_FOLDERS = 'CACHE_DIR="$CACHE_DIR" CONFIG_DIR="$CONFIG_DIR" env'
FOLDER_VARIABLES = (
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "ZDOTDIR",
    "UV_CACHE_DIR",
    "UV_PYTHON_CACHE_DIR",
    "UV_PYTHON_INSTALL_DIR",
    "UV_TOOL_DIR",
)
PYTHON = (PROJECT_ROOT / ".python-version").read_text().strip()
CLONE = Path(".cache", "dlp-scan")
ON_GITHUB = "https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main"
PROJECT_IN_CLONE = Path("PROJECTS", "intermediate", "dlp-scanner")
ANOTHER_PROJECT = Path("PROJECTS", "beginner", "hash-cracker")
REAL_PROGRAMS = (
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
UV = f"""#!/bin/sh
echo "$TMPDIR" >> "$HOME/temporary-folders"
case "${{XDG_CACHE_HOME:-/}}" in /*) ;; *) exit 2 ;; esac
pythons="${{XDG_DATA_HOME:-$HOME/.local/share}}/uv/python"
case "$1 $2" in
    "--version ") echo "uv 0.14.0 (x86_64-unknown-linux-gnu)" ;;
    "export --project")
        case "$*" in *" --frozen --no-dev "*) cat "$3/uv.lock" ;; *) exit 2 ;; esac ;;
    "python install")
        mkdir -p "$pythons"
        [ "$3" = --no-bin ] || : > "$HOME/.local/bin/python3.14" ;;
    "tool install")
        case "$*" in *" --python {PYTHON} "*) ;; *) exit 2 ;; esac
        [ ! -e "$UV_TOOL_BIN_DIR/dlp-scan" ] || [ "$3" = --force ] || exit 2
        for source; do :; done
        [ -f "${{source%%[#;]*}}/pyproject.toml" ] || exit 2
        ln -sf "{SCANNER}" "$UV_TOOL_BIN_DIR/dlp-scan" ;;
esac
"""
ON_INSTALL = '    "tool install")\n'
UV_THAT_FETCHES_PYTHON_ONLY_ON_REQUEST = UV.replace(
    ON_INSTALL,
    f'{ON_INSTALL}        [ -d "$pythons" ] || exit 2\n',
)
UV_WITH_AN_OLDER_BUILD = UV.replace(
    f'ln -sf "{SCANNER}"',
    f"""built=/bin/true
        case "$*" in *" --reinstall-package dlp-scanner "*) built="{SCANNER}" ;; esac
        ln -sf "$built\"""",
)
UV_THAT_KEEPS_THE_CONSTRAINTS = UV.replace(
    ON_INSTALL,
    f"""{ON_INSTALL}        for word; do
            [ "$before" != --constraints ] || cp "$word" "$HOME/constraints"
            before="$word"
        done
""",
)
UV_THAT_KEEPS_THE_TOOL_TO_ITSELF = UV.replace(
    ON_INSTALL,
    f"""{ON_INSTALL}        (umask 077 && mkdir -p "$UV_TOOL_DIR/dlp-scanner/bin")
        (umask 077 && : > "$UV_TOOL_DIR/dlp-scanner/code.py")
""",
)
UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS = UV.replace(
    ON_INSTALL,
    f"""{ON_INSTALL}        echo "$UV_TOOL_DIR|$UV_PYTHON_INSTALL_DIR" > "$HOME/kept-in"
""",
)
UV_THAT_REMEMBERS_THE_SOURCE = UV.replace(
    "for source; do :; done\n",
    'for source; do :; done\n        printf %s "$source" > "$HOME/source"\n',
)
UV_THAT_CANNOT_INSTALL = UV.replace(ON_INSTALL, f"{ON_INSTALL}        exit 2\n")
UV_THAT_CANNOT_LIST = UV.replace('cat "$3/uv.lock"', "exit 2")
UV_BEFORE_PYTHON_3_14 = """#!/bin/sh
[ "$1" = --version ] && echo "uv 0.8.24" && exit 0
exit 1
"""
ONLY_IN_THE_HOME = '#!/bin/sh\n[ "$PWD" = "$HOME" ] || exit 1\n'
WORKS = "#!/bin/sh\n"
RM_THAT_A_SIGNAL_HITS = f"""#!/bin/sh
kill $$
exec {shutil.which('rm')} "$@"
"""
CURL_WITHOUT_A_NETWORK = "#!/bin/sh\nexit 6\n"
UV_FROM_THE_WEB = """#!/bin/sh
cat <<'SCRIPT'
for needed in tar gzip; do command -v "$needed" >/dev/null || exit 1; done
folder="${XDG_DATA_HOME:-$HOME/.local/share}/../bin"
folder="${UV_INSTALL_DIR:-${UV_UNMANAGED_INSTALL:-$folder}}"
mkdir -p "$folder"
cp "$HOME/tools/spare-uv" "$folder/uv"
[ -n "$UV_UNMANAGED_INSTALL" ] || mkdir -p "$HOME/.config/uv"
[ -n "$UV_UNMANAGED_INSTALL$UV_NO_MODIFY_PATH" ] || echo "of uv" >> "$HOME/.profile"
SCRIPT
"""
UV_FROM_THE_WEB_WITH_AN_ERROR = UV_FROM_THE_WEB.replace(
    "\nSCRIPT\n",
    "\nexit 1\nSCRIPT\n",
)
WGET = UV_FROM_THE_WEB.replace(
    "#!/bin/sh\n",
    '#!/bin/sh\n[ "$*" = "-qO- https://astral.sh/uv/install.sh" ] || exit 4\n',
)
NEWER = "# a newer lock"
GIT = f"""#!/bin/sh
[ -d "$PWD" ] || exit 128
case "$*" in
    clone*)
        for folder; do :; done
        [ ! -e "$folder" ] || exit 128
        case "$*" in *" --sparse "*) ;; *) mkdir -p "$folder/{ANOTHER_PROJECT}" ;; esac
        folder="$folder/{PROJECT_IN_CLONE}"
        mkdir -p "$folder"
        cp "{PROJECT_ROOT}/pyproject.toml" "$folder"
        cp "{PROJECT_ROOT}/uv.lock" "$folder" ;;
    *" pull --ff-only "*) echo "{NEWER}" >> "$2/{PROJECT_IN_CLONE}/uv.lock" ;;
esac
"""
GIT_WITHOUT_THE_PROJECT = GIT.replace(
    f"$folder/{PROJECT_IN_CLONE}",
    f"$folder/{ANOTHER_PROJECT}",
)
GIT_THAT_IS_CUT_OFF = GIT.replace(f'cp "{PROJECT_ROOT}/uv.lock" "$folder"', "exit 128")
GIT_THAT_CONVERTS_LINE_ENDS = GIT.replace(
    f'cp "{PROJECT_ROOT}/pyproject.toml" "$folder"',
    """case "$*" in *" core.autocrlf=false "*) end='' ;; *) end='\\r' ;; esac
        printf "name = \\"dlp-scanner\\"$end\\n" > "$folder/pyproject.toml\"""",
)
GIT_THAT_ONLY_MAKES_WHOLE_CLONES = GIT_THAT_CONVERTS_LINE_ENDS.replace(
    'case "$*" in\n',
    'case "$*" in\n    *" --sparse "*) exit 129 ;;\n',
    1,
)
GIT_THAT_CANNOT_CHOOSE_FOLDERS = GIT_THAT_CONVERTS_LINE_ENDS.replace(
    'case "$*" in\n',
    'case "$*" in\n    *" sparse-checkout "*) exit 1 ;;\n',
    1,
)
GIT_WITHOUT_A_NETWORK = "#!/bin/sh\nexit 128\n"
GIT_THAT_CANNOT_PULL = GIT.replace(f'echo "{NEWER}" >>', "exit 1; echo >>")
ZSH_WITH_A_FOLDER_OF_ITS_OWN = """#!/bin/sh
echo "a greeting of .zshenv"
ZDOTDIR="$HOME/zsh" exec sh "$@"
"""
KEEP_HOME = "readonly HOME\n"
SIGNAL_TWICE = """
uv() {
    case "$1" in
        --version) echo "uv 0.14.0" ;;
        tool) kill "-$SIGNAL" $$ ;;
    esac
}
set -T
trap 'if [ "${FUNCNAME[0]-}" = finish ]; then kill "-$SIGNAL" $$; fi' DEBUG
"""
OF_SOMEBODY_ELSE = "/usr"
SEVERAL_OWNERS = f"""{KEEP_HOME}
[() {{
    case $1:${{THEIRS-}}: in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${{SHARED-}}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}}
"""
STAT = f"""#!/bin/sh
for path; do :; done
case ":$THEIRS:$SHARED:" in *":$path:"*) echo "${{OWNER:-root}}"; exit ;; esac
exec {shutil.which('stat')} "$@"
"""
STAT_OF_MACOS = '#!/bin/sh\n[ "$1 $2" = "-Lf %Su" ] && echo deploy\n'
GIVE_BACK = re.compile(
    r"^  x (?:.+; )?parts of your home belong to (.+)\. "
    r"Run this installer again after:  (.+)\nx install failed\n$",
    re.MULTILINE,
)
ID = """#!/bin/sh
case "$1" in -un) echo {name} ;; UNKNOWN) exit 1 ;; *) echo {uid} ;; esac
"""
OWNER = ID.format(name = "owner", uid = os.geteuid() or 1000)
OWNER_OF_NOTHING = ID.format(name = "owner", uid = os.geteuid() + 1)
OWNER_FROM_A_DOMAIN = ID.format(name = r"'CORP\jane'", uid = os.geteuid() + 1)
OWNER_WITHOUT_A_NAME = ID.format(
    name = f"{os.geteuid() + 1}; exit 1",
    uid = os.geteuid() + 1,
)
ROOT = ID.format(name = "root", uid = 0)
GETENT = """#!/bin/sh
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::${HOME%/*}/newcomer:/bin/bash"
"""
BECOMES_ROOT = '#!/bin/sh\nBY_ROOT=yes exec "$@"\n'
REFUSES = "#!/bin/sh\nexit 1\n"
APT_FOR_ROOT = """#!/bin/sh
[ "$BY_ROOT" = yes ] || exit 100
echo "Reading package lists..."
for package; do
    [ ! -e "$HOME/tools/spare-$package" ] || cp "$HOME/tools/spare-$package" "$HOME/tools/$package"
done
"""
ANY_PACKAGE_MANAGER = APT_FOR_ROOT.replace(
    '[ "$BY_ROOT" = yes ] || exit 100\n',
    'echo "by root: ${BY_ROOT:-no}, $*" >> "$HOME/package-manager"\n',
)
APT_WITHOUT_NEW_LISTS = APT_FOR_ROOT.replace(
    'echo "Reading package lists..."\n',
    '[ "$1" != update ] || exit 100\n',
)
APT_THAT_KEEPS_THE_CTRL_C_TO_ITSELF = f"""{APT_FOR_ROOT}
[ "$1" != install ] || {{ trap '' INT; kill -INT 0; }}
"""
APT_WITH_A_BROKEN_PACKAGE = f"{APT_FOR_ROOT}exit 100\n"
PROGRAMS = {
    "id": OWNER,
    "uv": UV,
    "spare-uv": UV,
    "curl": UV_FROM_THE_WEB,
    "spare-curl": UV_FROM_THE_WEB,
    "git": GIT,
    "spare-git": GIT,
    "spare-gzip": WORKS,
    "spare-tar": WORKS,
}

needs_folders_of_somebody_else = pytest.mark.skipif(
    os.geteuid() == 0,
    reason = "every folder belongs to root",
)


def _bash(
    home: Path,
    *arguments: str,
    text: str = "",
    first: str = KEEP_HOME,
    programs: dict[str,
                   str | None] | None = None,
    **variables: str,
) -> subprocess.CompletedProcess[str]:
    """
    Start bash on a machine whose programs reach neither root nor the network
    """
    tools = home / "tools"
    shutil.rmtree(tools, ignore_errors = True)
    tools.mkdir()
    (tools / "bash-env").write_text(first)
    stand_ins = {**PROGRAMS, **(programs or {})}
    for name in REAL_PROGRAMS:
        if name not in stand_ins:
            (tools / name).symlink_to(shutil.which(name) or name)
    for name, script in stand_ins.items():
        if script is not None:
            (tools / name).write_text(script)
            (tools / name).chmod(0o755)
    return subprocess.run(
        [tools / "bash",
         *arguments],
        input = text,
        cwd = home,
        env = {
            "HOME": str(home),
            "PATH": str(tools),
            "SHELL": "/bin/bash",
            "BASH_ENV": str(tools / "bash-env"),
            **variables
        },
        capture_output = True,
        text = True,
        check = False,
        timeout = TIME_LIMIT,
        start_new_session = True,
    )


def _run_instead_of_installing(
    home: Path,
    commands: str,
    *arguments: str,
    first: str = KEEP_HOME,
    programs: dict[str,
                   str | None] | None = None,
    **variables: str,
) -> str:
    """
    Give all of the installer but its last line to bash, and then other commands
    """
    script = INSTALLER.read_text(encoding = "utf-8")
    assert script.endswith(LAST_LINE)
    done = _bash(
        home,
        "-c",
        script.removesuffix(LAST_LINE) + commands,
        "install.sh",
        *arguments,
        first = first,
        programs = programs,
        **variables,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def _folders_in_use(home: Path, user: str, **variables: str) -> dict[str, str]:
    """
    Ask the installer where it and uv would put things
    """
    shown = _run_instead_of_installing(
        home,
        SHOW_FOLDERS,
        "--prefix",
        "tools",
        first = "",
        programs = {"id": user},
        **variables,
    )
    used = dict(line.split("=", 1) for line in shown.splitlines())
    names = {"CACHE_DIR", "CONFIG_DIR", "HOME", *FOLDER_VARIABLES}
    return {name: used[name] for name in names & used.keys()}


def _install(
    home: Path,
    *arguments: str,
    first: str = KEEP_HOME,
    programs: dict[str,
                   str | None] | None = None,
    **variables: str,
) -> subprocess.CompletedProcess[str]:
    """
    Pipe the installer into bash, as the README does
    """
    return _bash(
        home,
        "-s",
        "--",
        *arguments,
        text = INSTALLER.read_text(encoding = "utf-8"),
        first = first,
        programs = programs,
        **variables,
    )


def _leave_to_somebody_else(*folders: Path) -> dict[str, str]:
    """
    Make folders that belong to another user as far as the installer can tell
    """
    for folder in folders:
        folder.mkdir(parents = True, exist_ok = True)
    return {"THEIRS": ":".join(map(str, folders))}


def _in_a_new(shell: str, home: Path, command: str) -> str:
    """
    Paste a command into a bash that has just started
    """
    return subprocess.run(
        ["/bin/bash",
         shell,
         command],
        cwd = home,
        env = {
            "HOME": str(home),
            "PATH": "/usr/bin:/bin"
        },
        capture_output = True,
        text = True,
        check = False,
        timeout = TIME_LIMIT,
        start_new_session = True,
    ).stdout.strip()


def _own_home() -> str:
    """
    Ask bash for the home of whoever runs the tests, whatever HOME says
    """
    return subprocess.run(
        ["/bin/bash",
         "-c",
         "unset HOME; echo ~"],
        capture_output = True,
        text = True,
        check = True,
    ).stdout.strip()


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


@pytest.mark.parametrize("has_uv", [True, False])
@pytest.mark.parametrize("piped", [True, False])
def test_new_shells_find_the_command(
    tmp_path: Path,
    piped: bool,
    has_uv: bool,
) -> None:
    programs = {"uv": UV if has_uv else None}
    for _ in range(2):
        if piped:
            done = _install(tmp_path, programs = programs)
        else:
            done = _bash(tmp_path, str(INSTALLER), programs = programs)
        assert done.returncode == 0, done.stderr
        assert done.stdout == ""

    for shell in ("-ic", "-lc"):
        found = _in_a_new(shell, tmp_path, "command -v dlp-scan")
        assert found == f"{tmp_path}/.local/bin/dlp-scan"
    line = _path_line("bash", tmp_path / ".local/bin")
    for name in (".bashrc", ".profile"):
        assert (tmp_path / name).read_text() == f"\n{line}\n"


def test_the_commands_shown_at_the_end_work(tmp_path: Path) -> None:
    shown = _install(tmp_path).stderr
    assert_exist(COMMAND_SHOWN.findall(shown))
    [sample] = SAMPLE_SHOWN.findall(shown)
    assert "1 findings" in _in_a_new("-ic", tmp_path, sample)
    assert "&& just" not in shown
    assert shown.endswith(f"docs: {ON_GITHUB}/{PROJECT_IN_CLONE}\n")


@pytest.mark.parametrize(
    ("system",
     "complaint"),
    [
        ("MINGW64_NT-10.0-22631",
         "Windows unsupported. Use WSL."),
        ("FreeBSD",
         "unsupported OS: FreeBSD"),
    ],
)
def test_a_system_that_is_not_supported_is_named(
    tmp_path: Path,
    system: str,
    complaint: str,
) -> None:
    done = _install(tmp_path, programs = {"uname": f"#!/bin/sh\necho {system}\n"})
    assert done.returncode == 1
    assert f"x {complaint}\n" in done.stderr


def test_macos_is_supported(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"uname": "#!/bin/sh\necho Darwin\n"})
    assert done.returncode == 0, done.stderr


def test_the_folder_shown_at_the_end_may_contain_a_space(tmp_path: Path) -> None:
    home = tmp_path / "my home"
    home.mkdir()
    shown = _install(home, programs = {"just": WORKS}).stderr
    [enter] = re.findall(r"(cd .+) && just$", shown, re.MULTILINE)
    folder = _in_a_new("-c", home, f"{enter} && pwd")
    assert folder == f"{home}/.cache/dlp-scan/PROJECTS/intermediate/dlp-scanner"


@pytest.mark.parametrize(
    ("programs",
     "shown"),
    [
        ({
            "just": WORKS,
            "uv": None
        },
         True),
        ({
            "just": WORKS,
            "uv": UV_BEFORE_PYTHON_3_14
        },
         False),
        ({
            "just": WORKS,
            "uv": UV.replace("#!/bin/sh\n",
                             ONLY_IN_THE_HOME)
        },
         False),
        ({
            "just": ONLY_IN_THE_HOME
        },
         False),
    ],
    ids = ["new-uv",
           "old-uv",
           "uv-elsewhere",
           "just-elsewhere"],
)
def test_the_recipes_are_only_shown_where_they_run(
    tmp_path: Path,
    programs: dict[str,
                   str | None],
    shown: bool,
) -> None:
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 0, done.stderr
    assert ("&& just" in done.stderr) is shown


def test_the_recipes_are_not_shown_when_an_old_uv_comes_first(tmp_path: Path) -> None:
    _install(tmp_path, programs = {"uv": None})
    programs = {"just": WORKS, "uv": UV_BEFORE_PYTHON_3_14}
    path = f"{tmp_path}/tools:{tmp_path}/.local/bin"
    done = _install(tmp_path, programs = programs, PATH = path)
    assert done.returncode == 0, done.stderr
    assert "&& just" not in done.stderr


@pytest.mark.parametrize("caller", ["SUDO_USER", "DOAS_USER"])
def test_after_sudo_the_recipes_are_shown_if_the_caller_can_use_them(
    tmp_path: Path,
    caller: str,
) -> None:
    programs = {"id": ROOT, "just": WORKS}
    variables = {caller: "newcomer"}
    shown = _install(tmp_path, programs = programs, **variables).stderr
    assert "dlp-scan is ready" in shown
    assert "&& just" not in shown

    done = _bash(tmp_path, str(INSTALLER), programs = programs, **variables)
    assert "&& just" in done.stderr

    programs = {**programs, "uv": None}
    done = _bash(tmp_path, str(INSTALLER), programs = programs, **variables)
    assert done.returncode == 0, done.stderr
    assert "&& just" not in done.stderr


@pytest.mark.parametrize(
    ("user",
     "variables"),
    [
        (OWNER,
         {
             "SUDO_USER": "newcomer"
         }),
        (OWNER,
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
    ids = ["sudo-to-owner",
           "doas-to-owner",
           "root",
           "root-typing-sudo"],
)
def test_the_recipes_are_shown_in_a_clone_of_ones_own(
    tmp_path: Path,
    user: str,
    variables: dict[str,
                    str],
) -> None:
    programs = {"id": user, "just": WORKS, "uv": None}
    done = _install(tmp_path, programs = programs, **variables)
    assert done.returncode == 0, done.stderr
    assert "&& just" in done.stderr


@pytest.mark.parametrize(
    ("user",
     "folder",
     "has_it"),
    [
        (OWNER,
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
    tmp_path: Path,
    user: str,
    folder: str,
    has_it: bool,
) -> None:
    show = """works_in_a_new_terminal_at ~ eval 'echo "$PATH" > path'"""
    _run_instead_of_installing(
        tmp_path,
        f'INSTALL_DIR="{folder}"; {show}',
        programs = {"id": user},
        SUDO_USER = "newcomer",
    )
    path = (tmp_path / "path").read_text().strip().split(":")
    assert str(tmp_path / "tools") in path
    assert (folder in path) is has_it


def test_a_command_that_finds_nothing_is_not_called_ready(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"uv": UV.replace(str(SCANNER), "/bin/true")})
    assert done.returncode == 1
    assert "self-check failed" in done.stderr
    assert "is ready" not in done.stderr


def test_a_clone_that_was_cut_off_is_made_again(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"git": GIT_THAT_IS_CUT_OFF})
    assert done.returncode == 1
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr
    assert [kept.name for kept in (tmp_path / ".cache").iterdir()] == ["dlp-scan"]
    assert not (tmp_path / CLONE / ANOTHER_PROJECT).exists()


def test_a_cached_clone_without_the_project_is_replaced(tmp_path: Path) -> None:
    (tmp_path / CLONE / ".git").mkdir(parents = True)
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr


def test_a_repository_without_the_project_is_named(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"git": GIT_WITHOUT_THE_PROJECT})
    assert done.returncode == 1
    assert f"Cybersecurity-Projects.git has no {PROJECT_IN_CLONE}\n" in done.stderr


def test_a_clone_that_does_not_name_its_python_keeps_the_work_in_it(
    tmp_path: Path,
) -> None:
    project = tmp_path / CLONE / PROJECT_IN_CLONE
    project.mkdir(parents = True)
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(PROJECT_ROOT / name, project)
    (project / "my-rule.py").touch()
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr
    assert (project / "my-rule.py").exists()


def test_a_clone_in_which_the_project_was_renamed_is_kept(tmp_path: Path) -> None:
    project = tmp_path / CLONE / PROJECT_IN_CLONE
    project.mkdir(parents = True)
    (project / "pyproject.toml").write_text('name = "my-scanner"\n')
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr
    [kept] = (tmp_path / CLONE.parent).glob("dlp-scan.*")
    assert f"{tmp_path / CLONE} is incomplete or was changed" in done.stderr
    assert f"It is kept as {kept}, and a new clone takes its place" in done.stderr
    assert "my-scanner" in (kept / PROJECT_IN_CLONE / "pyproject.toml").read_text()
    assert "my-scanner" not in (project / "pyproject.toml").read_text()


def test_a_clone_stays_in_its_place_until_there_is_a_new_one(tmp_path: Path) -> None:
    project = tmp_path / CLONE / PROJECT_IN_CLONE
    project.mkdir(parents = True)
    (project / "my-rule.py").touch()
    done = _install(tmp_path, programs = {"git": GIT_WITHOUT_A_NETWORK})
    assert done.returncode == 1
    assert re.search(r"x clone failed from \S+\nx install failed\n$", done.stderr)
    assert (project / "my-rule.py").exists()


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
def test_a_clone_gets_the_line_ends_of_the_repository(tmp_path: Path, git: str) -> None:
    done = _install(tmp_path, programs = {"git": git})
    assert done.returncode == 0, done.stderr
    cloned = tmp_path / CLONE / PROJECT_IN_CLONE / "pyproject.toml"
    assert cloned.read_bytes() == b'name = "dlp-scanner"\n'


def test_a_clone_with_the_line_ends_of_windows_is_updated(tmp_path: Path) -> None:
    project = tmp_path / CLONE / PROJECT_IN_CLONE
    project.mkdir(parents = True)
    (project / "pyproject.toml").write_bytes(b'name = "dlp-scanner"\r\n')
    shutil.copy(PROJECT_ROOT / "uv.lock", project)
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr
    assert f"updating cached clone at {tmp_path / CLONE}\n" in done.stderr
    assert NEWER in (project / "uv.lock").read_text()


def test_an_update_installs_what_is_new_in_the_repository(tmp_path: Path) -> None:
    programs = {"uv": UV_THAT_KEEPS_THE_CONSTRAINTS}
    for expected in (False, True):
        done = _install(tmp_path, programs = programs)
        assert done.returncode == 0, done.stderr
        assert (NEWER in (tmp_path / "constraints").read_text()) is expected


def test_a_clone_that_git_cannot_update_is_installed_as_it_is(tmp_path: Path) -> None:
    _install(tmp_path)
    done = _install(tmp_path, programs = {"git": GIT_THAT_CANNOT_PULL})
    assert done.returncode == 0, done.stderr
    assert "pull failed; using existing clone" in done.stderr


@pytest.mark.parametrize(
    ("option",
     "complaint"),
    [
        (["--prefix"],
         "--prefix needs a directory"),
        (["--prefix="],
         "--prefix needs a directory"),
        (["--prefix",
          ""],
         "--prefix needs a directory"),
        (["--prefx",
          "tools"],
         "unknown option: --prefx (try --help)"),
    ],
)
def test_an_option_that_cannot_be_used_installs_nothing(
    tmp_path: Path,
    option: list[str],
    complaint: str,
) -> None:
    done = _install(tmp_path, *option)
    assert done.returncode == 1
    assert f"x {complaint}\n" in done.stderr
    assert [there.name for there in tmp_path.iterdir()] == ["tools"]


@pytest.mark.parametrize(
    ("option",
     "folder"),
    [
        (["--prefix=~/my bin"],
         "/my bin"),
        (["--prefix",
          "my bin"],
         "/my bin"),
        (["--prefix",
          "my bin/"],
         "/my bin"),
        (["--prefix=~"],
         ""),
    ],
)
def test_a_prefix_goes_on_the_path_in_full(
    tmp_path: Path,
    option: list[str],
    folder: str,
) -> None:
    done = _install(tmp_path, *option, programs = {"uv": None})
    assert done.returncode == 0, done.stderr
    for command in ("dlp-scan", "uv"):
        found = _in_a_new("-ic", tmp_path, f"command -v {command}")
        assert found == f"{tmp_path}{folder}/{command}"
    line = _path_line("bash", Path(f"{tmp_path}{folder}"))
    assert line in (tmp_path / ".bashrc").read_text().splitlines()


@pytest.mark.parametrize("folder", ["taken/bin", "link/bin"])
def test_a_prefix_that_cannot_be_written_is_named_at_once(
    tmp_path: Path,
    folder: str,
) -> None:
    (tmp_path / "taken").touch()
    (tmp_path / "link").symlink_to(NOWHERE)
    done = _install(tmp_path, "--prefix", folder)
    assert done.returncode == 1
    assert f"x cannot write to {tmp_path}/{folder}; choose another" in done.stderr
    assert not (tmp_path / CLONE).exists()


def test_a_folder_with_the_name_of_the_command_stays_as_it_is(tmp_path: Path) -> None:
    folder = tmp_path / "tools of mine/dlp-scan"
    folder.mkdir(parents = True)
    done = _install(tmp_path, "--prefix", folder.parent.name)
    assert done.returncode == 1
    assert f"{folder} is a folder; choose another directory" in done.stderr
    assert "existing install" not in done.stderr
    assert list(folder.iterdir()) == []


@pytest.mark.parametrize(
    ("shell",
     "variables",
     "written"),
    [
        ("zsh",
         {},
         ".zshrc"),
        ("zsh",
         {
             "ZDOTDIR": "zsh"
         },
         "zsh/.zshrc"),
        ("fish",
         {},
         ".config/fish/conf.d/dlp-scan.fish"),
        ("fish",
         {
             "XDG_CONFIG_HOME": "settings"
         },
         "settings/fish/conf.d/dlp-scan.fish"),
        *[(shell,
           {},
           ".profile") for shell in ("sh", "ash", "dash", "mksh", "ksh93")],
    ],
)
def test_the_path_goes_where_the_shell_reads_it(
    tmp_path: Path,
    shell: str,
    variables: dict[str,
                    str],
    written: str,
) -> None:
    (tmp_path / "zsh").mkdir()
    folders = {name: str(tmp_path / folder) for name, folder in variables.items()}
    _install(tmp_path, SHELL = f"/usr/bin/{shell}", **folders)
    line = _path_line(shell, tmp_path / ".local/bin")
    assert line in (tmp_path / written).read_text().splitlines()


@pytest.mark.parametrize(
    ("there",
     "written"),
    [
        (
            {
                ".bash_profile": "",
                ".bash_login": "",
                ".profile": ""
            },
            {".bashrc",
             ".bash_profile"},
        ),
        ({
            ".bash_login": "",
            ".profile": ""
        },
         {".bashrc",
          ".bash_login"}),
        ({
            ".bash_profile": ". ~/.bashrc\n",
            ".profile": ""
        },
         {".bashrc"}),
    ],
    ids = ["bash-profile",
           "bash-login",
           "a-login-that-reads-bashrc"],
)
def test_the_path_goes_into_the_first_file_that_a_login_reads(
    tmp_path: Path,
    there: dict[str,
                str],
    written: set[str],
) -> None:
    for name, text in there.items():
        (tmp_path / name).write_text(text)
    _install(tmp_path)
    line = _path_line("bash", tmp_path / ".local/bin")
    changed = {
        name
        for name in {*there, ".bashrc"}
        if line in (tmp_path / name).read_text().splitlines()
    }
    assert changed == written


def test_the_settings_of_other_shells_are_left_to_their_user(tmp_path: Path) -> None:
    done = _install(tmp_path, SHELL = "/usr/bin/tcsh")
    assert done.returncode == 0, done.stderr
    folder = f"{tmp_path}/.local/bin"
    told = f"! add {folder} to the front of the PATH in the settings of tcsh yourself\n"
    assert told in done.stderr
    assert "export PATH=" not in done.stderr
    written = {there.name for there in tmp_path.iterdir()}
    assert written == {".cache", ".local", "temporary-folders", "tools"}


@needs_folders_of_somebody_else
def test_root_keeps_a_folder_that_others_can_change_off_its_path(
    tmp_path: Path,
) -> None:
    home, folder = tmp_path / "home", tmp_path / "tools"
    home.mkdir()
    programs = {"id": ROOT, "chmod": WORKS}
    done = _install(home, "--prefix", str(folder), programs = programs)
    line = _path_line("bash", folder)
    told = f"add {folder} to the PATH of whoever uses it, or run:\n\n      {line}\n"
    assert done.returncode == 0, done.stderr
    assert f"! this terminal does not find dlp-scan yet; {told}" in done.stderr
    assert not {".bashrc", ".profile"} & {there.name for there in home.iterdir()}


def test_root_gets_a_folder_that_only_root_can_change_on_its_path(
    tmp_path: Path,
) -> None:
    _run_instead_of_installing(
        tmp_path,
        "others_can_change() { return 1; }; wire_path",
        "--prefix",
        "/opt/tools",
        programs = {"id": ROOT},
    )
    line = _path_line("bash", Path("/opt/tools"))
    assert line in (tmp_path / ".bashrc").read_text().splitlines()


def test_zsh_is_asked_for_a_folder_that_it_does_not_export(tmp_path: Path) -> None:
    (tmp_path / "zsh").mkdir()
    programs = {"zsh": ZSH_WITH_A_FOLDER_OF_ITS_OWN}
    _install(tmp_path, programs = programs, SHELL = "/usr/bin/zsh")
    line = _path_line("zsh", tmp_path / ".local/bin")
    assert line in (tmp_path / "zsh/.zshrc").read_text().splitlines()


@pytest.mark.parametrize(
    ("shell",
     "blocked",
     "advice"),
    [
        ("bash",
         [".bashrc"],
         "add that line and open a new one"),
        ("bash",
         [".bashrc",
          ".profile"],
         "add that line and open a new one"),
        ("fish",
         [".config"],
         "add that line and open a new one"),
        ("ksh",
         [".profile"],
         "add that line and log in again"),
    ],
)
def test_a_startup_file_that_cannot_be_written_is_left_to_the_user(
    tmp_path: Path,
    shell: str,
    blocked: list[str],
    advice: str,
) -> None:
    for name in blocked:
        (tmp_path / name).symlink_to(NOWHERE)
    done = _install(tmp_path, programs = {"uv": None}, SHELL = f"/usr/bin/{shell}")
    line = _path_line(shell, tmp_path / ".local/bin")
    assert done.returncode == 0, done.stderr
    for name in blocked:
        assert f"cannot write to {tmp_path}/{name}" in done.stderr
    assert f"Add this line to it yourself:  {line}\n" in done.stderr
    assert f"does not find dlp-scan yet; {advice}" in done.stderr


def test_nothing_is_left_to_do_where_the_terminal_finds_the_command(
    tmp_path: Path,
) -> None:
    folder = tmp_path / ".local/bin"
    done = _install(tmp_path, PATH = f"{tmp_path}/tools:{folder}")
    assert done.returncode == 0, done.stderr
    assert f"{folder} already on PATH" in done.stderr
    assert "  ! " not in done.stderr
    written = {there.name for there in tmp_path.iterdir()}
    assert written == {".cache", ".local", "temporary-folders", "tools"}


def test_the_installer_says_which_program_a_terminal_runs(tmp_path: Path) -> None:
    another, installed = tmp_path / "tools/dlp-scan", tmp_path / ".local/bin/dlp-scan"
    programs = {"dlp-scan": WORKS}
    advice = "open a new one, and delete that file if it runs there too, or run:"
    shown = _install(tmp_path, programs = programs).stderr
    assert f"this terminal still runs {another}; {advice}\n" in shown
    assert "existing install" not in shown

    path = f"{another.parent}:{installed.parent}"
    shown = _install(tmp_path, programs = programs, PATH = path).stderr
    assert f"existing install at {installed}, updating" in shown
    assert f"{another} comes first on your PATH" in shown
    assert "export PATH=" not in shown


@pytest.mark.parametrize(
    ("variable",
     "caller",
     "folder",
     "hint"),
    [
        (
            "SUDO_USER",
            "newcomer",
            "home/bin",
            "dlp-scan is installed for owner only; to use it as newcomer, "
            "run the installer again without sudo\n"
            "  ! if a terminal of owner does not find dlp-scan, run:",
        ),
        (
            "DOAS_USER",
            "newcomer",
            "home",
            "dlp-scan is installed for owner only; to use it as newcomer, "
            "run the installer again without doas\n"
            "  ! if a terminal of owner does not find dlp-scan, run:",
        ),
        (
            "SUDO_USER",
            "newcomer",
            "tools",
            "if your terminal does not find dlp-scan, run:",
        ),
        (
            "SUDO_USER",
            "owner",
            "home/bin",
            "this terminal does not find dlp-scan yet; open a new one, or run:",
        ),
    ],
)
def test_the_installer_says_who_finds_the_command_after_sudo(
    tmp_path: Path,
    variable: str,
    caller: str,
    folder: str,
    hint: str,
) -> None:
    home, chosen = tmp_path / "home", tmp_path / folder
    home.mkdir()
    done = _install(home, "--prefix", str(chosen), **{variable: caller})
    line = _path_line("bash", chosen)
    assert done.returncode == 0, done.stderr
    assert f"  dlp-scan is ready.\n\n  ! {hint}\n\n      {line}\n" in done.stderr


def test_after_sudo_the_installer_names_an_older_command(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    done = _install(
        home,
        "--prefix",
        str(tmp_path / "tools"),
        programs = {"dlp-scan": WORKS},
        SUDO_USER = "newcomer",
    )
    older = home / "tools/dlp-scan"
    assert f"does not find dlp-scan or still runs {older}, run:" in done.stderr


def _install_beside(
    tmp_path: Path,
    copy: str,
    folder: str,
    user: str = ROOT,
    **variables: str,
) -> str:
    """
    Install to a folder while newcomer has a copy, and return what was said
    """
    home, older = tmp_path / "home", tmp_path / "newcomer" / copy
    home.mkdir()
    older.parent.mkdir(parents = True)
    older.write_text(WORKS)
    older.chmod(0o755)
    programs = {"id": user, "getent": GETENT, "chmod": WORKS}
    chosen = str(tmp_path / folder)
    done = _install(home, "--prefix", chosen, programs = programs, **variables)
    assert done.returncode == 0, done.stderr
    return done.stderr


@pytest.mark.parametrize(
    ("variable",
     "copy"),
    [("SUDO_USER",
      ".local/bin/dlp-scan"),
     ("DOAS_USER",
      ".dlp-scan/bin/dlp-scan")],
)
def test_a_copy_that_the_caller_keeps_is_named_after_sudo(
    tmp_path: Path,
    variable: str,
    copy: str,
) -> None:
    shown = _install_beside(tmp_path, copy, "tools", **{variable: "newcomer"})
    older = tmp_path / "newcomer" / copy
    hint = f"is ready.\n\n  ! if your terminal still runs {older}, delete that file\n"
    assert hint in shown


@pytest.mark.parametrize(
    ("user",
     "caller",
     "copy",
     "folder"),
    [
        (ROOT,
         "newcomer",
         "bin/dlp-scan",
         "tools"),
        (ROOT,
         "newcomer",
         ".local/bin/dlp-scan",
         "newcomer/.local/bin"),
        (ROOT,
         "newcomer",
         ".local/bin/dlp-scan",
         "home/bin"),
        (ROOT,
         "stranger",
         ".local/bin/dlp-scan",
         "tools"),
        (ROOT,
         "",
         ".local/bin/dlp-scan",
         "tools"),
        (OWNER,
         "newcomer",
         ".local/bin/dlp-scan",
         "tools"),
    ],
    ids = [
        "in-a-folder-of-ones-own",
        "the-new-one",
        "beside-one-for-root",
        "of-somebody-unknown",
        "without-sudo",
        "beside-one-for-owner",
    ],
)
def test_no_other_copy_is_named_after_sudo(
    tmp_path: Path,
    user: str,
    caller: str,
    copy: str,
    folder: str,
) -> None:
    shown = _install_beside(tmp_path, copy, folder, user, SUDO_USER = caller)
    assert "delete that file" not in shown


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
            ["--prefix",
             OF_SOMEBODY_ELSE],
        ),
        (OWNER,
         {
             "SUDO_USER": "newcomer",
             "HOME": OF_SOMEBODY_ELSE
         },
         []),
        (OWNER,
         {
             "DOAS_USER": "newcomer",
             "HOME": OF_SOMEBODY_ELSE
         },
         ["--prefix=~"]),
    ],
    ids = ["a-folder",
           "below-the-home",
           "the-home"],
)
def test_nothing_is_put_into_a_folder_of_whoever_typed_sudo(
    tmp_path: Path,
    user: str,
    variables: dict[str,
                    str],
    option: list[str],
) -> None:
    done = _install(tmp_path, *option, programs = {"id": user}, **variables)
    tool = "sudo" if "SUDO_USER" in variables else "doas"
    caller = variables[f"{tool.upper()}_USER"]
    assert done.returncode == 1
    assert f"run this as {caller}, without {tool}; it asks" in done.stderr
    assert "installing" not in done.stderr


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
    tmp_path: Path,
    owner: str,
    tool: str,
    caller: str,
    advice: str,
) -> None:
    home, theirs = tmp_path / "home", tmp_path / "theirs"
    home.mkdir()
    programs: dict[str, str | None] = {"id": ROOT if caller else OWNER, "stat": STAT}
    variables = {"OWNER": owner, **_leave_to_somebody_else(theirs)}
    if tool:
        programs[tool] = BECOMES_ROOT
    if caller:
        variables[caller] = "newcomer"
    done = _install(
        home,
        "--prefix",
        f"{theirs}/new",
        first = SEVERAL_OWNERS,
        programs = programs,
        **variables,
    )
    told = f"  x {theirs}/new belongs to {advice} another directory with --prefix\n"
    assert done.returncode == 1
    assert done.stderr.endswith(f"{told}x install failed\n")
    assert [there.name for there in home.iterdir()] == ["tools"]


@needs_folders_of_somebody_else
def test_a_link_leads_to_the_owner_of_the_folder(tmp_path: Path) -> None:
    link, owner = tmp_path / "link", Path(OF_SOMEBODY_ELSE).owner()
    link.symlink_to(OF_SOMEBODY_ELSE)
    programs = {"id": ROOT}
    prefix = ["--prefix", "link"]
    done = _install(tmp_path, *prefix, programs = programs, SUDO_USER = "newcomer")
    assert done.returncode == 1
    assert done.stderr.startswith(f"  x {link} belongs to {owner}; run this with sudo")


@needs_folders_of_somebody_else
def test_the_owner_of_a_folder_is_found_on_macos(tmp_path: Path) -> None:
    programs = {"id": ROOT, "stat": STAT_OF_MACOS}
    prefix = ["--prefix", OF_SOMEBODY_ELSE]
    done = _install(tmp_path, *prefix, programs = programs, SUDO_USER = "newcomer")
    assert "belongs to deploy; run this with sudo -u deploy" in done.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "folder",
    [OF_SOMEBODY_ELSE,
     f"{OF_SOMEBODY_ELSE}/not/there/yet"],
)
def test_whoever_is_not_root_is_told_who_can_write_to_a_folder(
    tmp_path: Path,
    folder: str,
) -> None:
    owner = Path(OF_SOMEBODY_ELSE).owner()
    done = _install(tmp_path, "--prefix", folder, SUDO_USER = "newcomer")
    assert done.returncode == 1
    assert f"x {folder} belongs to {owner}; run this as {owner} or" in done.stderr


@pytest.mark.parametrize(
    ("command",
     "theirs",
     "whose",
     "needed"),
    [
        (["-s"],
         [".local/bin"],
         "root",
         [".local/bin"]),
        ([str(INSTALLER)],
         [".cache"],
         "root",
         [".cache"]),
        (
            ["-s"],
            [str(CLONE),
             ".local"],
            "root",
            [".local",
             str(CLONE)],
        ),
        (
            ["-s"],
            [".local",
             ".local/bin",
             ".cache",
             str(CLONE)],
            "root",
            [".local",
             ".cache"],
        ),
        (
            ["-s"],
            [".cache/uv",
             ".local/share/uv"],
            "root",
            [".cache/uv",
             ".local/share/uv"],
        ),
        (
            ["-s"],
            [f"{CLONE}/.git/objects/.theirs"],
            "somebody else",
            [str(CLONE)],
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
    tmp_path: Path,
    command: list[str],
    theirs: list[str],
    whose: str,
    needed: list[str],
) -> None:
    home = tmp_path / "my home"
    home.mkdir()
    done = _bash(
        home,
        *command,
        text = INSTALLER.read_text(encoding = "utf-8"),
        first = SEVERAL_OWNERS,
        programs = {
            "stat": STAT,
            "sudo": BECOMES_ROOT
        },
        **_leave_to_somebody_else(*(home / folder for folder in theirs)),
    )
    [(said, typed)] = GIVE_BACK.findall(done.stderr)
    folders = [str(home / folder) for folder in needed]
    assert done.returncode == 1
    assert said == whose
    assert shlex.split(typed) == ["sudo", "chown", "-R", "owner", *folders]
    assert "clon" not in done.stderr


@pytest.mark.parametrize(
    ("owner",
     "tools",
     "whose",
     "as_root"),
    [
        ("root",
         {
             "doas": BECOMES_ROOT
         },
         "root",
         "doas"),
        ("root",
         {},
         "root",
         "as root:"),
        ("UNKNOWN",
         {},
         "somebody else",
         "as root:"),
    ],
    ids = ["doas",
           "neither",
           "without-a-name"],
)
def test_the_command_says_whose_the_folders_are_and_who_gives_them_back(
    tmp_path: Path,
    owner: str,
    tools: dict[str,
                str | None],
    whose: str,
    as_root: str,
) -> None:
    done = _install(
        tmp_path,
        first = SEVERAL_OWNERS,
        programs = {
            **tools,
            "stat": STAT
        },
        OWNER = owner,
        **_leave_to_somebody_else(tmp_path / ".local"),
    )
    command = f"{as_root} chown -R owner {tmp_path}/.local"
    assert GIVE_BACK.findall(done.stderr) == [(whose, command)]


@pytest.mark.parametrize(
    ("command",
     "variable",
     "folder"),
    [
        ([str(INSTALLER)],
         "THEIRS",
         CLONE),
        (["-s"],
         "THEIRS",
         CLONE / PROJECT_IN_CLONE / "of-a-container"),
        (["-s"],
         "THEIRS",
         ".cache/other"),
        (["-s"],
         "THEIRS",
         ".config/uv"),
        (["-s"],
         "SHARED",
         ".cache"),
    ],
    ids = [
        "a-clone-that-is-not-used",
        "what-a-container-leaves-in-the-clone",
        "a-neighbor-in-the-cache",
        "the-settings-of-uv",
        "one-that-others-share",
    ],
)
def test_a_folder_that_the_installer_can_do_without_does_not_stop_it(
    tmp_path: Path,
    command: list[str],
    variable: str,
    folder: str | Path,
) -> None:
    _install(tmp_path)
    git = tmp_path / CLONE / ".git"
    git.mkdir()
    (git / "read-only").touch(mode = 0o400)
    (git / "link").symlink_to(OF_SOMEBODY_ELSE)
    (tmp_path / folder).mkdir(parents = True, exist_ok = True)
    done = _bash(
        tmp_path,
        *command,
        text = INSTALLER.read_text(encoding = "utf-8"),
        first = SEVERAL_OWNERS,
        programs = {"stat": STAT},
        **{variable: str(tmp_path / folder)},
    )
    assert done.returncode == 0, done.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("variable",
     "complaint"),
    [
        (
            "DLP_SCAN_INSTALL_DIR",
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
    tmp_path: Path,
    variable: str,
    complaint: str,
) -> None:
    link = tmp_path / "link"
    link.symlink_to(OF_SOMEBODY_ELSE)
    done = _install(tmp_path, **{variable: str(link)})
    told = complaint.format(link = link)
    assert done.returncode == 1
    assert f"  x {told}\nx install failed\n" in done.stderr


def test_nobody_is_told_to_use_sudo_because_the_home_is_not_theirs(
    tmp_path: Path,
) -> None:
    done = _install(
        tmp_path,
        first = SEVERAL_OWNERS,
        programs = {
            "stat": STAT,
            "sudo": BECOMES_ROOT
        },
        **_leave_to_somebody_else(tmp_path),
    )
    told = f"  x cannot write to {tmp_path}/.local/bin; choose another directory"
    assert done.returncode == 1
    assert f"{told} with --prefix\nx install failed\n" in done.stderr


@pytest.mark.parametrize("theirs", [CLONE, Path(".cache", "uv")], ids = ["clone", "uv"])
def test_one_command_also_gives_back_the_files_in_the_folders_of_uv(
    tmp_path: Path,
    theirs: Path,
) -> None:
    folders = {tmp_path / ".cache/uv", tmp_path / ".local/share/uv"}
    for folder in folders:
        (folder / "of-somebody").mkdir(parents = True)
    done = _install(
        tmp_path,
        first = SEVERAL_OWNERS,
        programs = {
            "id": OWNER_OF_NOTHING,
            "stat": STAT
        },
        **_leave_to_somebody_else(tmp_path / theirs),
    )
    needed = " ".join(map(str, sorted({tmp_path / theirs, *folders})))
    command = f"as root: chown -R owner {needed}"
    assert GIVE_BACK.findall(done.stderr) == [("root", command)]


def test_the_command_is_shown_in_the_color_of_an_error(tmp_path: Path) -> None:
    (tmp_path / ".cache/uv/of-somebody").mkdir(parents = True)
    shown = _run_instead_of_installing(
        tmp_path,
        'RED="<" RESET=">"; (main) </dev/null 2>&1 || true',
        first = SEVERAL_OWNERS,
        programs = {
            "id": OWNER_OF_NOTHING,
            "stat": STAT
        },
        **_leave_to_somebody_else(tmp_path / ".local"),
    )
    command = f"chown -R owner {tmp_path}/.local {tmp_path}/.cache/uv"
    [line] = [line for line in shown.splitlines() if "chown" in line]
    assert re.fullmatch(f"  <x [^<>]+  as root: {re.escape(command)}>", line)


def test_the_cache_is_needed_even_where_uv_has_one_of_its_own(tmp_path: Path) -> None:
    done = _bash(
        tmp_path,
        str(INSTALLER),
        first = SEVERAL_OWNERS,
        programs = {"stat": STAT},
        UV_CACHE_DIR = str(tmp_path / "of-uv"),
        **_leave_to_somebody_else(tmp_path / ".cache"),
    )
    command = f"as root: chown -R owner {tmp_path}/.cache"
    assert GIVE_BACK.findall(done.stderr) == [("root", command)]


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("uv",
     "complaint"),
    [
        (UV_THAT_CANNOT_INSTALL,
         "uv could not install dlp-scan"),
        (
            UV_THAT_CANNOT_LIST,
            f"uv could not list the dependencies in {CLONE / PROJECT_IN_CLONE}/uv.lock",
        ),
    ],
    ids = ["install",
           "list"],
)
@pytest.mark.parametrize(
    ("tools",
     "as_root"),
    [
        ({
            "doas": BECOMES_ROOT
        },
         "doas"),
        ({},
         "as root:"),
    ],
    ids = ["doas",
           "neither"],
)
def test_files_of_somebody_else_are_named_when_uv_fails(
    tmp_path: Path,
    tools: dict[str,
                str],
    as_root: str,
    uv: str,
    complaint: str,
) -> None:
    home = tmp_path / "my home"
    folders = [home / ".cache/uv", home / ".local/share/uv"]
    for folder in folders:
        (folder / "of-somebody").mkdir(parents = True)
    done = _install(home, programs = {**tools, "id": OWNER_OF_NOTHING, "uv": uv})
    assert done.returncode == 1
    assert f"{complaint}; parts of" in done.stderr.replace(f"{home}/", "")
    [(whose, command)] = GIVE_BACK.findall(done.stderr)
    expected = [*as_root.split(), "chown", "-R", "owner", *map(str, folders)]
    assert whose == "somebody else"
    assert shlex.split(command) == expected


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("variable",
     "folder"),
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
    tmp_path: Path,
    variable: str,
    folder: str,
) -> None:
    (tmp_path / folder / "of-somebody").mkdir(parents = True)
    programs = {"id": OWNER_OF_NOTHING, "uv": UV_THAT_CANNOT_INSTALL}
    elsewhere = str(tmp_path / "elsewhere")
    done = _install(tmp_path, programs = programs, **{variable: elsewhere})
    [(_, command)] = GIVE_BACK.findall(done.stderr)
    assert str(tmp_path / folder) in shlex.split(command)


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "cache"),
    [
        (OWNER,
         "home/.cache/uv"),
        (OWNER_OF_NOTHING,
         "shared/uv"),
        (ROOT,
         "home/.cache/uv"),
    ],
    ids = ["ones-own",
           "outside-the-home",
           "root"],
)
def test_nothing_has_to_be_given_back_when_uv_fails_over_something_else(
    tmp_path: Path,
    user: str,
    cache: str,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (tmp_path / cache / "of-somebody").mkdir(parents = True)
    done = _install(
        home,
        programs = {
            "id": user,
            "uv": UV_THAT_CANNOT_INSTALL
        },
        UV_CACHE_DIR = str(tmp_path / cache),
        XDG_DATA_HOME = str(tmp_path / "data"),
    )
    assert done.stderr.endswith("  x uv could not install dlp-scan\nx install failed\n")


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "name"),
    [
        (OWNER_FROM_A_DOMAIN,
         r"CORP\jane"),
        (OWNER_WITHOUT_A_NAME,
         str(os.geteuid() + 1)),
    ],
    ids = ["from-a-domain",
           "without-a-name"],
)
@pytest.mark.parametrize("theirs", [CLONE, ".cache/uv/files"], ids = ["clone", "uv"])
def test_the_command_names_whoever_gets_the_folders_back(
    tmp_path: Path,
    theirs: str | Path,
    user: str,
    name: str,
) -> None:
    done = _install(
        tmp_path,
        first = SEVERAL_OWNERS,
        programs = {
            "id": user,
            "stat": STAT,
            "uv": UV_THAT_CANNOT_INSTALL
        },
        **_leave_to_somebody_else(tmp_path / theirs),
    )
    [(_, command)] = GIVE_BACK.findall(done.stderr)
    before_the_folders, *_ = command.split(f" {tmp_path}", 1)
    assert shlex.split(before_the_folders) == ["as", "root:", "chown", "-R", name]


def test_files_of_somebody_else_do_not_matter_while_uv_works(tmp_path: Path) -> None:
    (tmp_path / ".cache/uv/of-somebody").mkdir(parents = True)
    done = _install(tmp_path, programs = {"id": OWNER_OF_NOTHING})
    assert done.returncode == 0, done.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("system",
     "advice"),
    [
        (
            "Darwin x86_64",
            "; on an Intel Mac it has to compile cryptography, "
            "which takes a C compiler and OpenSSL, "
            "see https://cryptography.io/en/latest/installation/",
        ),
        ("Darwin arm64",
         ""),
        ("Linux x86_64",
         ""),
    ],
)
def test_the_owner_of_an_intel_mac_is_told_what_uv_has_to_compile(
    tmp_path: Path,
    system: str,
    advice: str,
) -> None:
    kernel, _ = system.split()
    uname = f'#!/bin/sh\n[ "$1" = -sm ] && echo {system} || echo {kernel}\n'
    programs = {"uname": uname, "uv": UV_THAT_CANNOT_INSTALL}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 1
    assert f"x uv could not install dlp-scan{advice}\nx install" in done.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    ("user",
     "caller",
     "stays"),
    [
        (ROOT,
         "SUDO_USER",
         False),
        (OWNER,
         "DOAS_USER",
         False),
        (ROOT,
         "USER",
         True),
        (OWNER,
         "USER",
         True),
    ],
    ids = ["sudo-to-root",
           "doas-to-owner",
           "root",
           "owner"],
)
def test_a_home_that_sudo_kept_is_left_for_ones_own(
    tmp_path: Path,
    user: str,
    caller: str,
    stays: bool,
) -> None:
    variables = {"HOME": OF_SOMEBODY_ELSE, caller: "newcomer"}
    home = OF_SOMEBODY_ELSE if stays else _own_home()
    used = _folders_in_use(tmp_path, user, **variables)
    assert used == {
        "CACHE_DIR": f"{home}/.cache",
        "CONFIG_DIR": f"{home}/.config",
        "HOME": home,
    }


@pytest.mark.parametrize("before", ["unset HOME", "export HOME="])
def test_the_home_is_found_where_nothing_names_it(tmp_path: Path, before: str) -> None:
    home = _own_home()
    shown = _run_instead_of_installing(
        tmp_path,
        'env | grep ^HOME=; echo "$CACHE_DIR|$CONFIG_DIR|$INSTALL_DIR"',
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
        (OWNER,
         "DOAS_USER",
         OF_SOMEBODY_ELSE,
         False),
        (ROOT,
         "USER",
         OF_SOMEBODY_ELSE,
         False),
        (OWNER,
         "USER",
         OF_SOMEBODY_ELSE,
         True),
        (ROOT,
         "SUDO_USER",
         ".",
         True),
    ],
    ids = ["sudo-to-root",
           "doas-to-owner",
           "su-to-root",
           "owner",
           "ones-own-folders"],
)
def test_the_folders_of_somebody_else_are_left_for_those_of_the_home(
    tmp_path: Path,
    user: str,
    caller: str,
    parent: str,
    stay: bool,
) -> None:
    folder = str(tmp_path / parent / "not/there/yet")
    folders = dict.fromkeys(FOLDER_VARIABLES, folder)
    used = _folders_in_use(tmp_path, user, **folders, **{caller: "newcomer"})
    if stay:
        expected = {"CACHE_DIR": folder, "CONFIG_DIR": folder, **folders}
    else:
        expected = {
            "CACHE_DIR": f"{tmp_path}/.cache",
            "CONFIG_DIR": f"{tmp_path}/.config",
        }
    assert used == {"HOME": str(tmp_path), **expected}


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
        (PROGRAMS["id"],
         "tools",
         "|"),
    ],
    ids = ["root",
           "root-in-its-home",
           "somebody-else"],
)
def test_root_keeps_what_everybody_uses_outside_its_home(
    tmp_path: Path,
    user: str,
    folder: str,
    kept_in: str,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    programs = {
        "id": user,
        "uv": UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS,
        "chmod": WORKS,
    }
    done = _install(home, "--prefix", str(tmp_path / folder), programs = programs)
    assert done.returncode == 0, done.stderr
    assert (home / "kept-in").read_text() == f"{kept_in}\n"
    assert ("installing for everybody" in done.stderr) is (kept_in != "|")


def test_root_may_name_the_folders_for_what_everybody_uses(tmp_path: Path) -> None:
    home, tools, pythons = (tmp_path / name for name in ("home", "tools", "pythons"))
    home.mkdir()
    done = _install(
        home,
        "--prefix",
        str(tmp_path / "bin"),
        programs = {
            "id": ROOT,
            "uv": UV_THAT_TELLS_WHERE_IT_KEEPS_THINGS,
            "chmod": WORKS,
        },
        UV_TOOL_DIR = str(tools),
        UV_PYTHON_INSTALL_DIR = str(pythons),
    )
    assert done.returncode == 0, done.stderr
    assert (home / "kept-in").read_text() == f"{tools}|{pythons}\n"


def test_what_root_installs_for_everybody_can_be_read_by_everybody(
    tmp_path: Path,
) -> None:
    home, tools = tmp_path / "home", tmp_path / "shared/tools"
    home.mkdir()
    done = _bash(
        home,
        "-c",
        f'umask 077; bash "{INSTALLER}" --prefix "{tmp_path}/everybody/bin"',
        programs = {
            "id": ROOT,
            "uv": UV_THAT_KEEPS_THE_TOOL_TO_ITSELF
        },
        UV_TOOL_DIR = str(tools),
    )
    assert done.returncode == 0, done.stderr
    installed = tools / "dlp-scanner"
    for folder in (tmp_path / "everybody/bin", installed, installed / "bin"):
        assert folder.stat().st_mode & 0o777 == 0o755
    assert (installed / "code.py").stat().st_mode & 0o777 == 0o644


@needs_folders_of_somebody_else
@pytest.mark.parametrize("is_folder", [True, False])
def test_a_cache_that_cannot_be_written_is_named(
    tmp_path: Path,
    is_folder: bool,
) -> None:
    if is_folder:
        (tmp_path / ".cache").mkdir(mode = 0o500)
    else:
        (tmp_path / ".cache").touch()
    done = _install(tmp_path)
    assert done.returncode == 1
    assert f"cannot write to {tmp_path}/.cache; give the folder back" in done.stderr


@pytest.mark.parametrize("caller", [{}, {"SUDO_USER": "newcomer"}], ids = ["", "sudo"])
def test_a_relative_cache_folder_starts_where_the_user_is(
    tmp_path: Path,
    caller: dict[str,
                 str],
) -> None:
    variables = {"XDG_CACHE_HOME": "my cache", **caller}
    done = _install(tmp_path, programs = {"just": WORKS}, **variables)
    assert done.returncode == 0, done.stderr
    assert re.search(r"cd /.+ && just$", done.stderr, re.MULTILINE)
    assert [kept.name for kept in (tmp_path / "my cache").iterdir()] == ["dlp-scan"]


def test_temporary_files_are_kept_in_the_cache_and_removed(tmp_path: Path) -> None:
    done = _bash(tmp_path, str(INSTALLER))
    assert done.returncode == 0, done.stderr
    [used] = set((tmp_path / "temporary-folders").read_text().splitlines())
    assert Path(used).parent == tmp_path / ".cache"
    assert list((tmp_path / ".cache").iterdir()) == []


def test_a_signal_does_not_stop_the_clean_up(tmp_path: Path) -> None:
    done = _bash(tmp_path, str(INSTALLER), programs = {"rm": RM_THAT_A_SIGNAL_HITS})
    assert done.returncode == 0, done.stderr
    assert list((tmp_path / ".cache").iterdir()) == []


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
    tmp_path: Path,
    sent: str,
    status: int,
) -> None:
    first = KEEP_HOME + SIGNAL_TWICE
    done = _bash(tmp_path, str(INSTALLER), first = first, SIGNAL = sent)
    assert done.returncode == status, done.stderr
    assert "install failed" in done.stderr
    assert list((tmp_path / ".cache").iterdir()) == []


@pytest.mark.usefixtures("programs_hear_signals")
@pytest.mark.parametrize(
    ("missing",
     "too_far"),
    [
        (["git"],
         CLONE),
        (["curl",
          "uv"],
         Path(".local",
              "bin",
              "uv")),
    ],
    ids = ["git",
           "curl"],
)
def test_ctrl_c_stops_the_installer_when_the_package_manager_goes_on(
    tmp_path: Path,
    missing: list[str],
    too_far: Path,
) -> None:
    programs = {
        **dict.fromkeys(missing),
        "apt-get": APT_THAT_KEEPS_THE_CTRL_C_TO_ITSELF,
        "doas": BECOMES_ROOT,
    }
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 130, done.stderr
    assert not (tmp_path / too_far).exists()


@pytest.mark.parametrize(
    ("programs",
     "variables"),
    [
        ({
            "doas": BECOMES_ROOT
        },
         {}),
        ({
            "sudo": BECOMES_ROOT,
            "doas": REFUSES
        },
         {}),
        ({
            "id": ROOT,
            "sudo": REFUSES,
            "doas": REFUSES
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
    tmp_path: Path,
    programs: dict[str,
                   str | None],
    variables: dict[str,
                    str],
) -> None:
    programs = {**programs, "git": None, "apt-get": APT_FOR_ROOT}
    done = _install(tmp_path, programs = programs, **variables)
    assert done.returncode == 0, done.stderr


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
    tmp_path: Path,
    manager: str,
    called: str,
) -> None:
    programs = {"git": None, "doas": BECOMES_ROOT, manager: ANY_PACKAGE_MANAGER}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 0, done.stderr
    [call] = (tmp_path / "package-manager").read_text().splitlines()
    assert re.fullmatch(f"{called} git ca-certificates", call)


@pytest.mark.parametrize(
    ("managers",
     "complaint"),
    [
        ({
            "apt-get": REFUSES,
            "doas": BECOMES_ROOT
        },
         "could not install git"),
        ({},
         "no known package manager. Install manually: git"),
    ],
    ids = ["install-fails",
           "no-package-manager"],
)
def test_the_installer_says_when_it_is_git_that_is_missing(
    tmp_path: Path,
    managers: dict[str,
                   str | None],
    complaint: str,
) -> None:
    done = _install(tmp_path, programs = {"git": None, **managers})
    assert done.returncode == 1
    assert f"x {complaint}" in done.stderr


def test_lists_that_apt_cannot_read_do_not_stop_the_installer(tmp_path: Path) -> None:
    programs = {"git": None, "apt-get": APT_WITHOUT_NEW_LISTS, "doas": BECOMES_ROOT}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 0, done.stderr
    assert "apt update had errors; continuing" in done.stderr


@pytest.mark.parametrize(
    "typed",
    [
        f'cd "{PROJECT_ROOT.parent}" && bash "{PROJECT_ROOT.name}/install.sh"',
        f'cd "{PROJECT_ROOT}" && bash < install.sh',
        f'cd "{PROJECT_ROOT}" && bash "$HOME/install.sh"',
    ],
    ids = ["by-its-path",
           "piped-inside",
           "saved-elsewhere"],
)
def test_a_clone_installs_what_is_in_it(tmp_path: Path, typed: str) -> None:
    shutil.copy(INSTALLER, tmp_path)
    done = _bash(tmp_path, "-c", typed, CDPATH = ".")
    assert done.returncode == 0, done.stderr
    assert f"installing dlp-scan from {PROJECT_ROOT}\n" in done.stderr


@needs_folders_of_somebody_else
def test_the_installer_works_in_a_folder_whose_path_cannot_be_opened(
    tmp_path: Path,
) -> None:
    typed = f"""mkdir -p closed/clone && cd closed/clone
cp "{INSTALLER}" "{PROJECT_ROOT}/pyproject.toml" . && chmod 0 ..
bash ./install.sh; status=$?
chmod 700 ..; exit $status"""
    done = _bash(tmp_path, "-c", typed)
    assert done.returncode == 0, done.stderr
    assert f"from {tmp_path / CLONE / PROJECT_IN_CLONE}\n" in done.stderr


@pytest.mark.parametrize("folder", ["C#", "one; two"])
def test_a_clone_may_be_in_a_folder_whose_name_uv_would_cut(
    tmp_path: Path,
    folder: str,
) -> None:
    programs = {"uv": UV_THAT_REMEMBERS_THE_SOURCE}
    for clone in ("one", "another"):
        project = tmp_path / folder / clone
        project.mkdir(parents = True)
        for name in ("install.sh", "pyproject.toml", "uv.lock"):
            shutil.copy(PROJECT_ROOT / name, project)
        done = _bash(tmp_path, str(project / "install.sh"), programs = programs)
        assert done.returncode == 0, done.stderr
        assert f"installing dlp-scan from {project}\n" in done.stderr
        remembered = Path((tmp_path / "source").read_text())
        assert remembered.resolve() == project.resolve()


def test_an_older_build_that_uv_still_has_is_not_installed(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"uv": UV_WITH_AN_OLDER_BUILD})
    assert done.returncode == 0, done.stderr


def test_the_dependencies_get_the_versions_of_the_lock(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"uv": UV_THAT_KEEPS_THE_CONSTRAINTS})
    assert done.returncode == 0, done.stderr
    kept = (tmp_path / "constraints").read_text(encoding = "utf-8")
    assert kept == (PROJECT_ROOT / "uv.lock").read_text(encoding = "utf-8")


def test_uv_is_found_when_data_is_kept_elsewhere(tmp_path: Path) -> None:
    data = str(tmp_path / "data" / "share")
    done = _install(tmp_path, programs = {"uv": None}, XDG_DATA_HOME = data)
    assert done.returncode == 0, done.stderr


def test_a_uv_that_is_there_counts_though_its_installer_fails(tmp_path: Path) -> None:
    programs = {"uv": None, "curl": UV_FROM_THE_WEB_WITH_AN_ERROR}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 0, done.stderr


def test_wget_fetches_uv_where_there_is_no_curl(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"uv": None, "curl": None, "wget": WGET})
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("apt", [APT_FOR_ROOT, APT_WITH_A_BROKEN_PACKAGE])
@pytest.mark.parametrize(
    "missing",
    [["tar"],
     ["gzip"],
     ["curl",
      "git",
      "gzip",
      "tar"]],
    ids = " and ".join,
)
def test_what_the_installer_of_uv_needs_comes_from_the_package_manager(
    tmp_path: Path,
    missing: list[str],
    apt: str,
) -> None:
    programs = {**dict.fromkeys(missing), "apt-get": apt, "doas": BECOMES_ROOT}
    done = _install(tmp_path, programs = {**programs, "uv": None})
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("missing", ["tar", "gzip"])
def test_the_installer_says_when_it_cannot_unpack_uv(
    tmp_path: Path,
    missing: str,
) -> None:
    programs = {"uv": None, missing: None, "apt-get": REFUSES}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 1
    assert "x could not install tar and gzip; install them then" in done.stderr


def test_a_uv_that_is_there_needs_nothing_to_unpack_it(tmp_path: Path) -> None:
    done = _install(tmp_path, programs = {"tar": None, "gzip": None})
    assert done.returncode == 0, done.stderr


def test_python_is_fetched_before_the_command_is_installed(tmp_path: Path) -> None:
    programs = {"uv": UV_THAT_FETCHES_PYTHON_ONLY_ON_REQUEST}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 0, done.stderr


def test_the_python_of_uv_is_kept_off_the_path(tmp_path: Path) -> None:
    done = _install(tmp_path)
    assert done.returncode == 0, done.stderr
    installed = tmp_path / ".local" / "bin"
    assert [there.name for there in installed.iterdir()] == ["dlp-scan"]


@pytest.mark.parametrize("variables", [{}, {"UV_INSTALL_DIR": "tools"}])
def test_a_uv_that_is_too_old_for_the_python_is_left_as_it_is(
    tmp_path: Path,
    variables: dict[str,
                    str],
) -> None:
    folders = {name: str(tmp_path / folder) for name, folder in variables.items()}
    done = _install(tmp_path, programs = {"uv": UV_BEFORE_PYTHON_3_14}, **folders)
    assert done.returncode == 0, done.stderr
    assert f"uv 0.9.0 or newer, which {tmp_path}/tools/uv is not" in done.stderr
    assert (tmp_path / "tools" / "uv").read_text() == UV_BEFORE_PYTHON_3_14
    installed = tmp_path / ".local" / "bin"
    assert [there.name for there in installed.iterdir()] == ["dlp-scan"]
    assert [kept.name for kept in (tmp_path / ".cache").iterdir()] == ["dlp-scan"]
    assert not (tmp_path / ".config").exists()


def test_a_uv_that_is_too_old_is_not_used_when_no_other_can_be_fetched(
    tmp_path: Path,
) -> None:
    programs = {"uv": UV_BEFORE_PYTHON_3_14, "curl": CURL_WITHOUT_A_NETWORK}
    done = _install(tmp_path, programs = programs)
    assert done.returncode == 1
    assert "uv install failed" in done.stderr


@pytest.mark.parametrize(
    "version",
    [
        "0.9.0 (39b688653 2025-10-07)",
        "0.10.2",
        "1.0.0 (Homebrew 2027-01-05)",
    ],
)
def test_a_uv_that_has_the_python_is_used(tmp_path: Path, version: str) -> None:
    found = UV.replace("uv 0.14.0 (x86_64-unknown-linux-gnu)", f"uv {version}")
    done = _install(tmp_path, programs = {"uv": found, "curl": None})
    assert done.returncode == 0, done.stderr
    assert ERROR_OF_THE_SHELL not in done.stderr


def test_the_installer_names_the_python_of_the_project_and_its_first_uv() -> None:
    python = (PROJECT_ROOT / ".python-version").read_text().strip()
    script = INSTALLER.read_text(encoding = "utf-8")
    assert f'PYTHON_VERSION="{python}"' in script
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
    options = ["-p", "no:cacheprovider", "-c", str(PROJECT_ROOT / "pyproject.toml")]
    done = subprocess.run(
        [sys.executable,
         "-m",
         "pytest",
         *options,
         test],
        env = {
            **os.environ,
            "PYTEST_DEBUG_TEMPROOT": str(tmp_path)
        },
        capture_output = True,
        text = True,
        check = False,
        timeout = TIME_LIMIT,
    )
    assert done.returncode == 0, done.stdout
    assert list(tmp_path.rglob("left")) == []
