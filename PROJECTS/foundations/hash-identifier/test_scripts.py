"""
©AngelaMos | 2026
test_scripts.py

Tests for the shell half of the project: install.sh and `just run`

New to the project? Read test_hash_identifier.py first and come back
later. This file exists because a broken install script stops a
beginner before the first hash is ever identified

────────────────────────────────────────────────────────────────────
How you test a script that installs software
────────────────────────────────────────────────────────────────────
Not on your own machine. Every install.sh test builds a PRETEND
COMPUTER in a temporary folder: a fresh home directory, plus one
folder of commands that is the only thing on its PATH. uv, just, and
curl are tiny stand-ins, so nothing is downloaded and nothing on your
real machine changes. The install.sh that runs is the real one

The `just run` tests need no pretending. They call the real recipe,
exactly like you do
"""

# Standard library: `os.environ` is the set of environment variables
# our own process got, and `os.name` tells Windows from everything else.
import os

# Standard library: `shutil.which("just")` answers "where is this
# command?", or None when it is not installed.
import shutil

# Standard library: starts other programs and captures what they print.
import subprocess

# Standard library: `sys.prefix` is the folder of the virtual
# environment these tests run in.
import sys

# Standard library: reads TOML, the file format of uv.lock.
import tomllib

# Standard library: file paths as objects.
from pathlib import Path

# Third-party: the test runner.
import pytest


PROJECT = Path(__file__).parent
MD5_SAMPLE = "5f4dcc3b5aa765d61d8327deb882cf99"
BCRYPT_SAMPLE = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"

# =============================================================================
# just run
# =============================================================================

needs_just = pytest.mark.skipif(
    not (shutil.which("just") and shutil.which("uv")),
    reason = "just and uv are not installed",
)


def just_run(*arguments: str) -> subprocess.CompletedProcess[str]:
    """
    Call the real `just run` recipe with these arguments after it
    """
    command = ["just", "run", *arguments]
    environment = os.environ | {
        # Use the environment we are already in, and do not reinstall it
        "UV_PROJECT_ENVIRONMENT": sys.prefix,
        "UV_NO_SYNC": "1",
        # Tell rich it is printing to a wide screen with no color support,
        # so no color code or line break lands in the middle of a hash
        "TTY_COMPATIBLE": "0",
        "COLUMNS": "200",
    }
    return subprocess.run(
        command,
        cwd = PROJECT,
        env = environment,
        capture_output = True,
        text = True,
        check = False,
    )


@needs_just
def test_just_run_shows_the_help_page() -> None:
    """
    `just run -- --help` reaches the tool as an option, not as a hash
    """
    result = just_run("--", "--help")
    assert result.returncode == 0
    assert "Identify a hash string by prefix" in result.stdout


@needs_just
@pytest.mark.parametrize("typed", [f"-- --top 1 {MD5_SAMPLE}", f"-- {MD5_SAMPLE} -n 1"])
def test_just_run_accepts_options(typed: str) -> None:
    """
    Options work before and after the hash
    """
    result = just_run(*typed.split())
    assert result.returncode == 0
    assert "MD5" in result.stdout
    assert "NTLM" not in result.stdout


@needs_just
@pytest.mark.parametrize("typed", ["", "--"])
def test_just_run_without_a_hash_explains_itself(typed: str) -> None:
    """
    No hash means usage instructions, with or without the `--`
    """
    result = just_run(*typed.split())
    assert result.returncode == 0
    assert "Usage: just run -- <hash>" in result.stdout


@needs_just
def test_just_run_does_not_expand_dollar_signs() -> None:
    """
    The hash arrives with every `$` still in it
    """
    result = just_run("--", BCRYPT_SAMPLE)
    assert result.returncode == 0
    assert BCRYPT_SAMPLE in result.stdout


@needs_just
def test_just_run_does_not_execute_the_hash() -> None:
    """
    A line break in the text does not turn the rest of it into a command

    The text may come out of a file somebody else wrote, so this is the
    difference between looking at a hash and running a stranger's code
    """
    result = just_run("--", "$6$salt$hash\necho this line ran #")
    assert "this line ran" not in result.stdout.splitlines()
    # The tool got all of it, and spells the line break out as `\n`
    assert r"$6$salt$hash\necho this line ran #" in result.stdout


# =============================================================================
# install.sh
# =============================================================================

needs_unix = pytest.mark.skipif(
    os.name == "nt",
    reason = "the pretend computer needs a Unix system (use WSL)",
)

# The ordinary commands our scripts use. The pretend computer borrows
# these from the real one
SYSTEM_COMMANDS = (
    "basename",
    "bash",
    "cat",
    "chmod",
    "dirname",
    "grep",
    "gzip",
    "mkdir",
    "mktemp",
    "rm",
    "sh",
    "tar",
)

# A stand-in command that repeats what it was told to do
ECHO = '#!/bin/sh\necho "$(basename "$0") $*"\n'

# A stand-in for curl. The real one downloads the install scripts of uv
# and just. This one prints a script that creates a stand-in uv or just.
# Like the real scripts, just's refuses to overwrite an existing copy
# unless it is called with `--force`. A test can set UV_SCRIPT_ENDS to a
# last line for the script of uv, such as `exit 1`
CURL = """#!/bin/sh
case "$*" in
    *astral.sh/uv*) name=uv ;;
    *just.systems*) name=just; echo 'case "$*" in *--force*) ;; *) [ ! -e "$HOME/.local/bin/just" ] || exit 1 ;; esac' ;;
    *) exit 0 ;;
esac
cat <<EOF
mkdir -p "$HOME/.local/bin"
echo '#!/bin/sh' > "$HOME/.local/bin/$name"
chmod +x "$HOME/.local/bin/$name"
EOF
[ "$name" != uv ] || echo "${UV_SCRIPT_ENDS:-}"
"""

# A stand-in for a just that is too old for our justfile. The real one
# tells you its version, and stops at the first `[group(...)]` line
# whatever else you ask of it
OLD_JUST = """#!/bin/sh
if [ "$1" = --version ]; then
    echo "just 1.21.0"
    exit 0
fi
echo 'error: Unknown attribute `group`' >&2
exit 1
"""

# A stand-in for the uv that a version manager puts on your PATH, before
# you have picked a version. It is there, and it does not work
UV_WITHOUT_A_VERSION = "#!/bin/sh\necho 'No version is set for uv' >&2\nexit 126\n"

# Plenty of startup files mention our folder in a comment, which does
# nothing. The installer must not mistake that for the real thing
STARTUP_FILE = "# export PATH=$HOME/.local/bin:$PATH\n"

FIND_BOTH = "command -v uv; command -v just"


def add_command(computer: Path, name: str, script: str = ECHO) -> None:
    """
    Put an executable script on the PATH of the pretend computer
    """
    command = computer / "bin" / name
    command.write_text(script)
    command.chmod(0o755)


def run_on(
    computer: Path,
    *command: str,
    shell: str = "/bin/bash",
    folder: Path | str = PROJECT,
    **variables: str,
) -> subprocess.CompletedProcess[str]:
    """
    Run a command on the pretend computer, as if typed into its terminal

    The terminal is in the project folder, unless `folder` names another
    """
    environment = {
        "HOME": str(computer / "home"),
        "PATH": str(computer / "bin"),
        "SHELL": shell,
        **variables,
    }
    return subprocess.run(
        command,
        cwd = folder,
        env = environment,
        capture_output = True,
        text = True,
        check = False,
        # Cut the tie to your real terminal, so an interactive shell in
        # here cannot take control of it
        start_new_session = True,
    )


def assert_found_both(
    terminal: subprocess.CompletedProcess[str],
    computer: Path,
) -> None:
    """
    FIND_BOTH printed the pretend computer's own uv and just

    A terminal may print a greeting first, so we look at the last two
    lines. Checking the folder makes sure we did not find a uv or just
    that is installed on your real machine
    """
    uv, just = terminal.stdout.splitlines()[-2 :]
    assert uv.startswith(str(computer)) and uv.endswith("/uv")
    assert just.startswith(str(computer)) and just.endswith("/just")


@pytest.fixture
def computer(tmp_path: Path) -> Path:
    """
    Build a pretend computer that has curl, but not uv, just, or git
    """
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / ".bashrc").write_text(STARTUP_FILE)
    (tmp_path / "bin").mkdir()
    for name in SYSTEM_COMMANDS:
        (tmp_path / "bin" / name).symlink_to(shutil.which(name) or name)
    add_command(tmp_path, "curl", CURL)
    return tmp_path


@needs_unix
def test_installer_works_with_an_old_python3(computer: Path) -> None:
    """
    The version of `python3` does not matter, because uv finds its own
    """
    add_command(computer, "uv")
    add_command(computer, "just")
    add_command(computer, "python3", "#!/bin/sh\necho 3.12\n")
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 0
    assert "just setup" in result.stdout.splitlines()


@needs_unix
def test_installer_runs_the_tests_before_it_says_complete(computer: Path) -> None:
    """
    "Install complete!" means that the tool works, not only that it is there
    """
    add_command(computer, "just")
    output = run_on(computer, "bash", "install.sh").stdout
    assert output.index("\njust test\n") < output.index("Install complete!")


@needs_unix
def test_next_steps_can_be_pasted_into_every_shell(computer: Path) -> None:
    """
    In zsh, a # behind a command is an argument and not a comment
    """
    output = run_on(computer, "bash", "install.sh").stdout
    next_steps = output.split("Next steps:")[1]
    assert "\n    just run -- " in next_steps
    assert "#" not in next_steps


@needs_unix
def test_installer_keeps_out_of_tmp(computer: Path) -> None:
    """
    The tests get a folder in your home for their temporary files

    Some computers do not let a program run from /tmp. The folder has to
    be gone when the installer is done
    """
    # A stand-in for just that says which folder it was given
    add_command(computer, "just", '#!/bin/sh\necho "$1 uses $(cd "$TMPDIR" && pwd)"\n')
    lines = run_on(computer, "bash", "install.sh").stdout.splitlines()
    [folder] = [line.split()[-1] for line in lines if line.startswith("test uses")]
    assert folder.startswith(str(computer / "home"))
    assert not Path(folder).exists()


@needs_unix
def test_installer_reports_failing_tests(computer: Path) -> None:
    """
    When the tests fail, the installer fails too and says what to do next

    The advice needs uv and just, so a new terminal still has to find them
    """
    # A stand-in for just whose every recipe works, except for `just test`
    add_command(computer, "just", '#!/bin/sh\n[ "$1" != test ]\n')
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 1
    assert "Install complete!" not in result.stdout
    assert "Tests fail right after install" in result.stderr
    new_terminal = run_on(computer, "bash", "-ic", FIND_BOTH)
    assert_found_both(new_terminal, computer)


def test_no_package_needs_git() -> None:
    """
    Many people download this project as a ZIP and do not have git

    uv needs git for a package that comes from a git repository. That is
    true for ANY package in uv.lock, even one that `just setup` skips,
    because uv looks at all of them when you add or update a package
    """
    lock_file = tomllib.loads((PROJECT / "uv.lock").read_text(encoding = "utf-8"))
    from_git = [p["name"] for p in lock_file["package"] if "git" in p["source"]]
    assert from_git == []


# What it takes to download something and unpack it
DOWNLOAD_TOOLS = ["curl", "tar", "gzip"]


@needs_unix
@pytest.mark.parametrize("tool", DOWNLOAD_TOOLS)
def test_installer_says_how_to_get_a_missing_tool(computer: Path, tool: str) -> None:
    """
    A missing curl, tar or gzip stops it before it changes anything
    """
    (computer / "bin" / tool).unlink()
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 1
    assert f"apt install {tool}" in result.stderr
    assert not (computer / "home" / ".local").exists()


@needs_unix
def test_installer_needs_those_tools_only_to_download(computer: Path) -> None:
    """
    With uv and just in place there is nothing to download
    """
    add_command(computer, "uv")
    add_command(computer, "just")
    for tool in DOWNLOAD_TOOLS:
        (computer / "bin" / tool).unlink()
    assert run_on(computer, "bash", "install.sh").returncode == 0


@needs_unix
def test_installer_starts_without_a_home_variable(computer: Path) -> None:
    """
    A computer that runs the script by itself may not say where home is

    This only asks for the help page. Without HOME the script finds your
    REAL home folder, and a test has no business in there
    """
    # `env -u HOME` starts a command with everything but HOME
    command = ["/usr/bin/env", "-u", "HOME", "bash", "install.sh", "--help"]
    result = run_on(computer, *command)
    assert result.returncode == 0
    assert "Usage: ./install.sh" in result.stdout


@needs_unix
def test_installer_replaces_a_uv_that_does_not_work(computer: Path) -> None:
    """
    A uv that is there but gives no answer is as good as none
    """
    add_command(computer, "uv", UV_WITHOUT_A_VERSION)
    # A stand-in for just whose setup needs a uv that works, like the real one
    add_command(computer, "just", '#!/bin/sh\n[ "$1" != setup ] || uv --version\n')
    assert run_on(computer, "bash", "install.sh").returncode == 0

    new_terminal = run_on(computer, "bash", "-ic", "command -v uv")
    working_uv = computer / "home" / ".local" / "bin" / "uv"
    assert new_terminal.stdout.splitlines()[-1] == str(working_uv)


@needs_unix
def test_installer_goes_on_when_uv_is_there_despite_a_failure(computer: Path) -> None:
    """
    The install script of uv can report a failure after uv is in place

    It ends by leaving a note for itself in ~/.config, and fails when it
    may not write there. uv works without that note
    """
    result = run_on(computer, "bash", "install.sh", UV_SCRIPT_ENDS = "exit 1")
    assert result.returncode == 0
    assert "reported a problem" in result.stdout
    assert "Install complete!" in result.stdout


@needs_unix
def test_installer_says_so_when_uv_does_not_arrive(computer: Path) -> None:
    """
    A download that fails ends the install with a reason, not in silence
    """
    # A stand-in for curl that fails the way the real one does when the
    # server answers with an error
    add_command(computer, "curl", "#!/bin/sh\nexit 22\n")
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 1
    assert "uv could not be installed" in result.stderr
    assert "Install complete!" not in result.stdout


@needs_unix
def test_installer_puts_a_newer_just_in_front_of_an_old_one(computer: Path) -> None:
    """
    A just that cannot read our justfile is not good enough

    Ubuntu 24.04 hands out such a just. The installer and every `just`
    command after it would stop at "Unknown attribute"
    """
    add_command(computer, "uv")
    add_command(computer, "just", OLD_JUST)
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 0
    assert "just 1.21.0 is too old" in result.stdout

    new_terminal = run_on(computer, "bash", "-ic", "command -v just")
    newer_just = computer / "home" / ".local" / "bin" / "just"
    assert new_terminal.stdout.splitlines()[-1] == str(newer_just)


@needs_unix
def test_installer_needs_curl_to_replace_an_old_just(computer: Path) -> None:
    """
    A just that is too old means a download, and a download takes curl
    """
    add_command(computer, "uv")
    add_command(computer, "just", OLD_JUST)
    (computer / "bin" / "curl").unlink()
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 1
    assert "apt install curl" in result.stderr


@needs_unix
def test_installer_replaces_an_old_just_in_its_own_folder(computer: Path) -> None:
    """
    An old just in ~/.local/bin sits where the new one has to go
    """
    folder = computer / "home" / ".local" / "bin"
    folder.mkdir(parents = True)
    (folder / "just").write_text(OLD_JUST)
    (folder / "just").chmod(0o755)
    assert run_on(computer, "bash", "install.sh").returncode == 0
    assert "Unknown attribute" not in (folder / "just").read_text()


@needs_unix
def test_installer_can_be_started_from_another_folder(computer: Path) -> None:
    """
    The recipes are next to the script, wherever your terminal is

    The next steps then begin with the way to the project folder
    """
    # A stand-in for just that says which folder it was called in
    add_command(computer, "just", '#!/bin/sh\necho "$1 in $PWD"\n')
    project = PROJECT.resolve()
    result = run_on(computer, "bash", str(project / "install.sh"), folder = computer)
    assert result.returncode == 0
    assert f"setup in {project}" in result.stdout.splitlines()

    [step] = [line for line in result.stdout.splitlines() if line.startswith("  cd ")]
    arrived = run_on(computer, "bash", "-c", f"{step} && pwd", folder = computer)
    assert arrived.stdout.strip() == str(project)

    in_the_project = run_on(computer, "bash", "install.sh")
    assert "  cd " not in in_the_project.stdout


@needs_unix
@pytest.mark.parametrize("option", ["-h", "--help"])
def test_installer_explains_itself(computer: Path, option: str) -> None:
    """
    Asking what the installer does must not start it
    """
    result = run_on(computer, "bash", "install.sh", option)
    assert result.returncode == 0
    assert "Usage: ./install.sh" in result.stdout
    assert not (computer / "home" / ".local").exists()


@needs_unix
def test_installer_stops_at_a_typo(computer: Path) -> None:
    """
    An option it does not know is no reason to go ahead and install
    """
    result = run_on(computer, "bash", "install.sh", "--hlep")
    assert result.returncode == 1
    assert "--hlep" in result.stderr
    assert not (computer / "home" / ".local").exists()


@needs_unix
@pytest.mark.parametrize("already_there", ["", "uv", "just"])
def test_terminals_find_the_tools_after_install(
    computer: Path,
    already_there: str,
) -> None:
    """
    A new terminal just works, and the open one does after the printed line
    """
    if already_there:
        add_command(computer, already_there)
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 0

    new_terminal = run_on(computer, "bash", "-ic", FIND_BOTH)
    assert_found_both(new_terminal, computer)

    # The brackets on the left unpack a list that must hold ONE item, so
    # this also fails when the line is missing or printed twice
    [advice] = [line for line in result.stdout.splitlines() if "export PATH" in line]
    open_terminal = run_on(computer, "bash", "-c", f"{advice}\n{FIND_BOTH}")
    assert_found_both(open_terminal, computer)


@needs_unix
@pytest.mark.parametrize("already_there", ["", "uv"])
def test_installer_can_run_twice(computer: Path, already_there: str) -> None:
    """
    A second run in the same terminal succeeds and adds nothing
    """
    if already_there:
        add_command(computer, already_there)
    startup_files = [computer / "home" / name for name in (".bashrc", ".profile")]
    run_on(computer, "bash", "install.sh")
    after_first_run = [file.read_text() for file in startup_files]

    assert run_on(computer, "bash", "install.sh").returncode == 0
    assert [file.read_text() for file in startup_files] == after_first_run


@needs_unix
def test_installer_leaves_a_working_path_alone(computer: Path) -> None:
    """
    No startup file is edited when the terminal already finds both tools
    """
    add_command(computer, "uv")
    add_command(computer, "just")
    result = run_on(computer, "bash", "install.sh")
    assert result.returncode == 0
    assert "export PATH" not in result.stdout
    assert (computer / "home" / ".bashrc").read_text() == STARTUP_FILE


# Which file each shell reads when a new terminal opens
STARTUP_FILES = {
    "/bin/zsh": ".zshrc",
    "/usr/bin/fish": ".config/fish/config.fish",
    "/bin/dash": ".profile",
}


@needs_unix
@pytest.mark.parametrize("shell,startup_file", STARTUP_FILES.items())
def test_installer_edits_the_startup_file_of_your_shell(
    computer: Path,
    shell: str,
    startup_file: str,
) -> None:
    """
    The PATH line goes into a file that your shell actually reads
    """
    result = run_on(computer, "bash", "install.sh", shell = shell)
    assert result.returncode == 0
    assert "/.local/bin" in (computer / "home" / startup_file).read_text()


@needs_unix
@pytest.mark.parametrize(
    "shell,variable,startup_file",
    [
        ("/bin/zsh",
         "ZDOTDIR",
         ".zshrc"),
        ("/usr/bin/fish",
         "XDG_CONFIG_HOME",
         "fish/config.fish"),
    ],
)
def test_installer_finds_startup_files_that_you_moved(
    computer: Path,
    shell: str,
    variable: str,
    startup_file: str,
) -> None:
    """
    zsh and fish read their files from the folder that a variable names
    """
    folder = computer / "home" / "dotfiles"
    run_on(computer, "bash", "install.sh", shell = shell, **{variable: str(folder)})
    assert "/.local/bin" in (folder / startup_file).read_text()


@needs_unix
def test_installer_does_not_promise_that_dash_reads_its_file(computer: Path) -> None:
    """
    dash reads .profile at a login, and nothing in a new terminal
    """
    result = run_on(computer, "bash", "install.sh", shell = "/bin/dash")
    assert "Log in again" in result.stdout
    assert "Open a new one" not in result.stdout


@needs_unix
@pytest.mark.parametrize("blocked", [".config", ".config/fish/config.fish"])
def test_installer_finishes_without_the_startup_file(
    computer: Path,
    blocked: str,
) -> None:
    """
    A startup file we cannot write to costs you some typing, not the install

    The script says which file it is and prints the line to add. It must
    not send you to a new terminal, because that one would not work either
    """
    # With fish two steps can fail: making the folder, and writing the
    # file in it. A link that leads nowhere stops either one. Taking away
    # the permission to write would not, because root may write anywhere
    in_the_way = computer / "home" / blocked
    in_the_way.parent.mkdir(parents = True, exist_ok = True)
    in_the_way.symlink_to("/no/such/folder/file")

    result = run_on(computer, "bash", "install.sh", shell = "/usr/bin/fish")
    startup_file = computer / "home" / ".config/fish/config.fish"
    assert result.returncode == 0
    assert result.stderr == ""
    assert f"Could not write to {startup_file}" in result.stdout
    assert "export PATH" in result.stdout
    assert "Open a new one" not in result.stdout
    assert "Next steps:" in result.stdout


# A login, over ssh for example, reads the first of these that exists and
# skips .bashrc. A new bash terminal on a Mac does the same. `-l` starts
# bash like that
LOGIN_FILES = [".bash_profile", ".bash_login", ".profile"]


@needs_unix
def test_a_new_login_finds_the_tools(computer: Path) -> None:
    """
    A home folder without any login file gets one
    """
    run_on(computer, "bash", "install.sh")
    new_login = run_on(computer, "bash", "-lic", FIND_BOTH)
    assert_found_both(new_login, computer)


@needs_unix
@pytest.mark.parametrize("login_file", LOGIN_FILES)
def test_a_login_file_keeps_what_was_in_it(computer: Path, login_file: str) -> None:
    """
    Finding the tools must not switch off the rest of your settings
    """
    (computer / "home" / login_file).write_text("echo still here\n")
    run_on(computer, "bash", "install.sh")
    new_login = run_on(computer, "bash", "-lic", FIND_BOTH)
    assert_found_both(new_login, computer)
    assert "still here" in new_login.stdout


@needs_unix
def test_a_login_file_that_reads_bashrc_stays_as_it_is(computer: Path) -> None:
    """
    Most systems give you one like that, and it needs no line of its own
    """
    login_file = computer / "home" / ".profile"
    login_file.write_text(". ~/.bashrc\n")
    run_on(computer, "bash", "install.sh")
    assert login_file.read_text() == ". ~/.bashrc\n"
    new_login = run_on(computer, "bash", "-lic", FIND_BOTH)
    assert_found_both(new_login, computer)
