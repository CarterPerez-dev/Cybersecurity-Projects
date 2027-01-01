"""
©AngelaMos | 2026
test_scripts.py

Tests for install.sh and uninstall.sh, on a machine that is made up

The scripts really run, but in a throwaway home and with a PATH that has nothing
on it but SYSTEM_TOOLS and stand-ins. A program that a script starts to use has
to be added there first. Every stand-in is a link to stub_tool.sh, which writes
each call into a log and answers as the files in the state folder say. A call of
sudo or doas is not in the log. A stand-in that it runs is, with root as user.

Tests:
  install.sh - clones, caches, ways to get Docker, root, ports, and signals
  uninstall.sh - what it removes, what it leaves alone, and when it stops
  Compose files - publish the app on 127.0.0.1 only
  justfile - builds the images, and installs packages before the checks

Connects to:
  install.sh, uninstall.sh, compose.yml, dev.compose.yml, justfile - under test
  stub_tool.sh - stands in for docker, git, sudo, and all the others
  conftest.py - app_port, for the tests with a real curl, wget, or busybox
"""

import os
import re
import shlex
import shutil
import signal
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
STUB = Path(__file__).parent / "fixtures" / "stub_tool.sh"
PUBLISHED = re.compile(r'^\s+- "(\S+):80"$', re.MULTILINE)
PACKAGE_INSTALL = re.compile(
    r"\|(apt-get|dnf|zypper) install |\|pacman -S(yu)? |\|apk add "
)
PACKAGES_WITH_DOCKER = ("docker", "moby-engine")
COMPOSE_COMMAND = re.compile(r"^ .+: +(.*docker compose .+)$", re.MULTILINE)
CLOSED_PORT = 9
DEAD_PROXY = f"http://127.0.0.1:{CLOSED_PORT}"
OF_SOMEBODY_ELSE = "/usr"
UID_OF_SOMEBODY_ELSE = str(os.geteuid() + 1)
FOLDER_VARIABLES = ("XDG_CACHE_HOME", "DOCKER_CONFIG", "BUILDX_CONFIG")
SUBDIR = Path("PROJECTS", "advanced", "rveng")
ON_GITHUB = "https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main"
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
LAST_LINE = "main </dev/null\n"

needs_just = pytest.mark.skipif(
    shutil.which("just") is None,
    reason = "needs just on PATH"
)
needs_folders_of_somebody_else = pytest.mark.skipif(
    os.geteuid() == 0,
    reason = "every folder belongs to root"
)

SYSTEM_TOOLS = (
    "awk",
    "bash",
    "cat",
    "chmod",
    "cp",
    "date",
    "dirname",
    "env",
    "find",
    "grep",
    "head",
    "mkdir",
    "mktemp",
    "mv",
    "rm",
    "rmdir",
    "seq",
    "sh",
    "touch",
    "tr",
    "uname",
)
STUBBED_TOOLS = (
    "id",
    "sudo",
    "usermod",
    "docker",
    "git",
    "curl",
    "sleep",
    "stat",
    "apt-cache",
)
PROJECT_FILES = ("compose.yml", "dev.compose.yml", "install.sh", "uninstall.sh")
KEEP_HOME = "readonly HOME\n"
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
SIGNAL_TWICE = """
sudo() { kill "-$SIGNAL" $$; }
set -T
trap 'if [ "${FUNCNAME[0]-}" = finish ]; then kill "-$SIGNAL" $$; fi' DEBUG
"""
END_WITH_AN_ERROR = "trap 'exit 100' EXIT\n"
AGE_THE_SCRIPT = 'touch -t 200001010000 "$0"\n'
KEEP_THE_CTRL_C_AND_FAIL = "trap '' INT; kill -INT 0; exit 1\n"
REFUSE_THE_DISTRIBUTION = "echo \"ERROR: Unsupported distribution 'kali'\"; exit 1\n"
PODMAN = "podman version 5.4.2"
GIVE_BACK = re.compile(
    r"^  x (?:.+; )?parts of your home belong to (.+)\. "
    r"Run this installer again after:  (.+)\nx install failed\n$",
    re.MULTILINE
)

Finished = subprocess.CompletedProcess[str]


class Machine:
    """
    A throwaway home on which every outside tool is a stub
    """
    def __init__(self, root: Path) -> None:
        self.bin = root / "bin"
        self.snap = root / "snap/bin"
        self.state = root / "state"
        self.sbin = self.state / "sbin"
        self.home = root / "home"
        self.cwd = root / "cwd"
        self.project = self.state / "rveng"
        self.clone = self.home / ".cache/rveng-src" / SUBDIR
        self.visible_clone = self.home / "rveng-cache/rveng-src" / SUBDIR
        there = (self.bin, self.snap, self.sbin, self.home, self.cwd, self.project)
        for folder in there:
            folder.mkdir(parents = True)
        for name in PROJECT_FILES:
            shutil.copy2(ROOT / name, self.project)
        for tool in SYSTEM_TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool) or tool)
        self.add(*STUBBED_TOOLS)
        self.set("bash-env", KEEP_HOME)
        self.set("network", "up")
        self.set("repository", "complete")
        self.set("line-ends", "kept")
        self.set("sparse-clones", "made")
        self.set("ctrl-c", "")
        self.set("uid", str(os.geteuid() or 1000))
        self.set("owner", "root")
        self.set("usermod", "there")
        self.set("kept-by-sudo", "")
        self.set("snap-opens", "")
        self.set("engine", "Docker version 28.5.1, build e180ab8")
        self.set("daemon", "ready")
        self.set("compose", "installed")
        self.set("compose-package", "docker-compose-plugin")
        self.set("compose-candidates", "docker-compose 2.26.1-4")
        self.set("docker-packages", "docker")
        self.set("package-status", "0")
        self.set("docker-script", "")
        self.set("up-status", "0")
        self.set("down-status", "0")
        self.set("app", "answering")

    def add(self, *tools: str) -> None:
        """
        Put stand-ins for these tools on the PATH
        """
        for tool in tools:
            (self.bin / tool).symlink_to(STUB)

    def remove(self, tool: str) -> None:
        """
        Take a tool off the PATH
        """
        (self.bin / tool).unlink()

    def move(self, tool: str, folder: Path) -> None:
        """
        Move a tool to another folder
        """
        (self.bin / tool).rename(folder / tool)

    def set(self, name: str, value: str) -> None:
        """
        Tell the stand-ins through a file how to answer
        """
        (self.state / name).write_text(value)

    def become(self, system: str) -> None:
        """
        Make uname name another system
        """
        self.remove("uname")
        self.add("uname")
        self.set("system", system)

    def add_clone(self) -> None:
        """
        Put a clone into the cache, as an earlier install would have done
        """
        shutil.copytree(self.project, self.clone)

    def leave_to_somebody_else(self, *folders: Path) -> dict[str, str]:
        """
        Make folders that belong to another user as far as a script can tell
        """
        for folder in folders:
            folder.mkdir(parents = True, exist_ok = True)
        self.set("bash-env", SEVERAL_OWNERS)
        return {"THEIRS": ":".join(map(str, folders))}

    def add_other_project(self) -> None:
        """
        Put a compose project that is not rveng into the working folder
        """
        layout = self.cwd / "infra" / "docker"
        layout.mkdir(parents = True)
        (layout / "api.dockerfile").touch()
        (self.cwd / "compose.yml").write_text("name: other\nservices: {}\n")

    def pipe(self, script: str, *args: str, **variables: str) -> Finished:
        """
        Run a script the way curl | bash does
        """
        text = (self.project / script).read_text()
        return self._bash(["-s", "--", *args], text, variables)

    def run(self, script: Path, **variables: str) -> Finished:
        """
        Run a script from its file
        """
        return self._bash([str(script)], "", variables)

    def paste(self, command: str, **variables: str) -> Finished:
        """
        Run a command line, as if the user had pasted it
        """
        return self._bash(["-c", command], "", variables)

    def run_without_the_last_line(self, script: str, commands: str) -> str:
        """
        Give all of a script but its last line to bash, and then other commands
        """
        text = (self.project / script).read_text()
        assert text.endswith(LAST_LINE)
        result = self.paste(text.removesuffix(LAST_LINE) + commands)
        assert result.returncode == 0, result.stderr
        return result.stdout

    def _bash(self, args: list[str], stdin: str, variables: dict[str, str]) -> Finished:
        """
        Start bash with the home, the PATH, and the stand-ins of this machine
        """
        return subprocess.run(
            ["bash",
             *args],
            input = stdin,
            cwd = self.cwd,
            env = {
                "PATH": f"{self.bin}:{self.snap}",
                "HOME": str(self.home),
                "BASH_ENV": str(self.state / "bash-env"),
                "STUB_DIR": str(self.state),
                **variables
            },
            capture_output = True,
            text = True,
            check = False,
            timeout = 60,
            start_new_session = True,
        )

    def calls(self) -> list[str]:
        """
        List the calls in the log: who, in which folder, and what
        """
        return (self.state / "log").read_text().splitlines()

    def compose_calls(self) -> list[str]:
        """
        List the calls of docker compose that do more than ask a question
        """
        questions = (" version", " config -q")
        return [
            c for c in self.calls() if " compose " in c and not c.endswith(questions)
        ]

    def requested_packages(self) -> list[str]:
        """
        List the packages of Docker that a package manager was asked for
        """
        installs = [c for c in self.calls() if PACKAGE_INSTALL.search(c)]
        words = [word for call in installs for word in call.split()]
        return [word for word in words if word.startswith(PACKAGES_WITH_DOCKER)]


def _up(user: str, folder: Path, port: int = 8790) -> list[str]:
    """
    What the log has to show when the stack is started
    """
    settings = f"NGINX_HOST_PORT={port}"
    return [f"{user}|{folder}|{settings} docker compose up -d --build"]


def _calls_beside_id(machine: Machine) -> list[str]:
    """
    List the logged calls apart from the question who runs the script
    """
    return [call for call in machine.calls() if "|id " not in call]


def _down(user: str, folder: Path) -> list[str]:
    """
    What the log has to show when both stacks are removed
    """
    options = "down -v --rmi local --remove-orphans"
    return [
        f"{user}|{folder}|docker compose -f - {options} < name: {name}"
        for name in ("rveng", "rveng-dev")
    ]


@pytest.fixture()
def machine(tmp_path: Path) -> Machine:
    return Machine(tmp_path)


@pytest.fixture()
def programs_hear_signals() -> Iterator[None]:
    """
    Undo for the programs of a test that pytest may have been told to ignore signals
    """
    before = {number: signal.signal(number, signal.SIG_DFL) for number in SIGNALS}
    yield
    for number, handler in before.items():
        signal.signal(number, handler)


def test_piped_install_leaves_another_compose_project_alone(machine: Machine):
    machine.add_other_project()
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_install_run_inside_a_clone_uses_it(machine: Machine):
    machine.cwd = machine.project
    machine.pipe("install.sh")
    assert machine.compose_calls() == _up("learner", machine.project)


def test_install_run_by_path_uses_its_own_clone(machine: Machine):
    machine.run(machine.project / "install.sh")
    assert machine.compose_calls() == _up("learner", machine.project)


def test_install_saved_elsewhere_uses_the_clone_around_it(machine: Machine):
    saved = machine.home / "install.sh"
    shutil.copy2(machine.project / "install.sh", saved)
    machine.cwd = machine.project
    machine.run(saved)
    assert machine.compose_calls() == _up("learner", machine.project)


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_scripts_find_their_clone_with_cdpath_set(machine: Machine, script: str):
    machine.cwd = machine.project.parent
    result = machine.run(Path(machine.project.name, script), CDPATH = ".")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls()[0].split("|")[1] == str(machine.project)


@needs_folders_of_somebody_else
def test_install_works_in_a_folder_whose_path_cannot_be_opened(machine: Machine):
    typed = f"""mkdir -p closed/clone && cd closed/clone
cp "{machine.project}"/* . && chmod 0 ..
bash ./install.sh; status=$?
chmod 700 ..; exit $status"""
    result = machine.paste(typed)
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_a_clone_that_was_cut_off_is_made_again(machine: Machine):
    machine.set("network", "down")
    assert machine.pipe("install.sh").returncode != 0
    machine.set("network", "up")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert {file.name for file in machine.clone.iterdir()} == set(PROJECT_FILES)
    assert not (machine.home / ".cache/rveng-src/PROJECTS/beginner").exists()


def test_a_cached_clone_without_the_project_is_replaced(machine: Machine):
    (machine.home / ".cache/rveng-src/.git").mkdir(parents = True)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_a_clone_in_which_the_project_was_renamed_is_kept(machine: Machine):
    machine.add_clone()
    (machine.clone / "compose.yml").write_text("name: my-rveng\n")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    cache = machine.home / ".cache"
    [kept] = cache.glob("rveng-src.*")
    assert f"{cache}/rveng-src is incomplete or was changed" in result.stderr
    assert f"It is kept as {kept}, and a new clone takes its place" in result.stderr
    mine = kept / machine.clone.relative_to(cache / "rveng-src") / "compose.yml"
    assert mine.read_text() == "name: my-rveng\n"
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_a_clone_stays_in_its_place_until_there_is_a_new_one(machine: Machine):
    machine.clone.mkdir(parents = True)
    (machine.clone / "my-challenge.md").touch()
    machine.set("network", "down")
    assert machine.pipe("install.sh").returncode != 0
    assert (machine.clone / "my-challenge.md").exists()


def test_an_update_brings_what_is_new_in_the_repository(machine: Machine):
    for updated in (False, True):
        result = machine.pipe("install.sh")
        assert result.returncode == 0, result.stderr
        assert (machine.clone / "newer").exists() is updated


def test_a_clone_that_git_cannot_update_is_started_as_it_is(machine: Machine):
    machine.add_clone()
    machine.set("network", "down")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert "pull failed; using existing clone" in result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


@pytest.mark.parametrize("sparse", ["made", "refused", "unfinished"])
def test_a_clone_gets_the_line_ends_of_the_repository(machine: Machine, sparse: str):
    machine.set("line-ends", "converted")
    machine.set("sparse-clones", sparse)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert b"\r" not in (machine.clone / "compose.yml").read_bytes()


def test_a_clone_with_the_line_ends_of_windows_is_updated_and_removed(machine: Machine):
    machine.add_clone()
    (machine.clone / "compose.yml").write_bytes(b"name: rveng\r\nservices: {}\r\n")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert (machine.clone / "newer").exists()
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert not machine.clone.exists()


def test_install_carries_on_after_it_had_to_install_git(machine: Machine):
    machine.remove("git")
    machine.add("apt-get")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_install_says_when_it_is_git_that_is_missing(machine: Machine):
    machine.remove("git")
    machine.add("apt-get")
    machine.set("network", "down")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert "could not install git" in result.stderr
    assert machine.compose_calls() == []


def test_a_repository_without_the_project_is_named(machine: Machine):
    machine.set("repository", "renamed")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert f"Cybersecurity-Projects.git has no {SUBDIR}\n" in result.stderr
    assert machine.compose_calls() == []


def test_install_finishes_on_a_machine_without_docker(machine: Machine):
    machine.remove("docker")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


def test_the_script_of_docker_is_kept_in_the_cache_and_removed(machine: Machine):
    machine.remove("docker")
    machine.set("docker-script", 'echo "${TMPDIR:-} $0" > "$STUB_DIR/kept-in"\n')
    machine.pipe("install.sh", STUB_USER = "root")
    folder, script = (machine.state / "kept-in").read_text().split()
    cache = machine.home / ".cache"
    assert Path(folder).parent == cache
    assert Path(script).parent == Path(folder)
    assert [kept.name for kept in cache.iterdir()] == ["rveng-src"]


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "missing, cloned",
    [("docker",
      True),
     ("docker",
      False),
     ("git",
      False)]
)
@pytest.mark.parametrize("is_folder", [True, False], ids = ["read-only", "a file"])
def test_a_cache_that_cannot_be_written_is_named_before_anything_is_installed(
    machine: Machine,
    is_folder: bool,
    missing: str,
    cloned: bool
):
    if cloned:
        machine.cwd = machine.project
    machine.remove(missing)
    machine.add("apt-get")
    if is_folder:
        (machine.home / ".cache").mkdir(mode = 0o500)
    else:
        (machine.home / ".cache").touch()
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert f"cannot write to {machine.home}/.cache; give the folder" in result.stderr
    assert _calls_beside_id(machine) == []


def test_a_clone_with_docker_needs_no_cache(machine: Machine):
    (machine.home / ".cache").touch()
    result = machine.run(machine.project / "install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.project)


@pytest.mark.parametrize("caller", [{}, {"SUDO_USER": "newcomer"}], ids = ["", "sudo"])
def test_a_relative_cache_folder_starts_where_the_user_is(
    machine: Machine,
    caller: dict[str,
                 str]
):
    machine.remove("docker")
    cache = machine.cwd / "my cache"
    result = machine.pipe("install.sh", XDG_CACHE_HOME = "my cache", **caller)
    assert result.returncode == 0, result.stderr
    assert re.search(r"sudo docker compose -f /.+/compose\.yml down", result.stderr)
    assert [kept.name for kept in cache.iterdir()] == ["rveng-src"]
    result = machine.pipe("uninstall.sh", XDG_CACHE_HOME = "my cache")
    assert result.returncode == 0, result.stderr
    assert list(cache.iterdir()) == []


def test_a_signal_does_not_stop_the_clean_up(machine: Machine):
    machine.remove("docker")
    machine.remove("rm")
    machine.add("rm")
    result = machine.run(machine.project / "install.sh")
    assert result.returncode == 0, result.stderr
    assert list((machine.home / ".cache").iterdir()) == []


@pytest.mark.usefixtures("programs_hear_signals")
@pytest.mark.parametrize("sent, status", [("HUP", 129), ("INT", 130), ("TERM", 143)])
def test_an_installer_that_is_stopped_twice_cleans_up(
    machine: Machine,
    sent: str,
    status: int
):
    machine.remove("docker")
    machine.set("bash-env", KEEP_HOME + SIGNAL_TWICE)
    result = machine.run(machine.project / "install.sh", SIGNAL = sent)
    assert result.returncode == status, result.stderr
    assert result.stderr.count("install failed") == 1
    assert list((machine.home / ".cache").iterdir()) == []


@pytest.mark.usefixtures("programs_hear_signals")
def test_ctrl_c_during_the_script_of_docker_installs_no_packages(machine: Machine):
    machine.remove("docker")
    machine.add("dnf")
    machine.set("docker-script", KEEP_THE_CTRL_C_AND_FAIL)
    result = machine.pipe("install.sh")
    assert result.returncode == 130, result.stderr
    assert machine.requested_packages() == []


@pytest.mark.usefixtures("programs_hear_signals")
def test_ctrl_c_during_the_installation_of_git_makes_no_clone(machine: Machine):
    machine.remove("git")
    machine.add("apt-get")
    machine.set("ctrl-c", "pressed")
    result = machine.pipe("install.sh")
    assert result.returncode == 130, result.stderr
    assert not [call for call in machine.calls() if "|git clone " in call]


@pytest.mark.usefixtures("programs_hear_signals")
def test_ctrl_c_while_the_lists_are_read_installs_no_compose(machine: Machine):
    machine.add("apt-get")
    machine.set("compose", "missing")
    machine.set("ctrl-c", "pressed")
    result = machine.pipe("install.sh")
    assert result.returncode == 130, result.stderr
    assert machine.requested_packages() == []


@needs_folders_of_somebody_else
@pytest.mark.parametrize("cloned", [True, False], ids = ["in a clone", "piped"])
@pytest.mark.parametrize("caller, tool", [("SUDO_USER", "sudo"), ("DOAS_USER", "doas")])
def test_nothing_is_put_into_a_home_that_sudo_kept(
    machine: Machine,
    cloned: bool,
    caller: str,
    tool: str
):
    if cloned:
        machine.cwd = machine.project
    variables = {"HOME": OF_SOMEBODY_ELSE, "STUB_USER": "root", caller: "newcomer"}
    result = machine.pipe("install.sh", **variables)
    assert result.returncode != 0
    assert f"run this as newcomer, without {tool}; it asks" in result.stderr
    assert _calls_beside_id(machine) == []


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "caller",
    ["SUDO_USER",
     "DOAS_USER",
     "USER"],
    ids = ["sudo",
           "doas",
           "su"]
)
def test_root_puts_nothing_into_other_folders_of_somebody_else(
    machine: Machine,
    caller: str
):
    kept = dict.fromkeys(FOLDER_VARIABLES, f"{OF_SOMEBODY_ELSE}/not/there/yet")
    variables = {**kept, "STUB_USER": "root", caller: "newcomer"}
    result = machine.pipe("install.sh", **variables)
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


@needs_folders_of_somebody_else
def test_whoever_is_not_root_may_use_folders_of_somebody_else(machine: Machine):
    machine.cwd = machine.project
    folder = f"{OF_SOMEBODY_ELSE}/not/there/yet"
    result = machine.pipe("install.sh", DOCKER_CONFIG = folder)
    assert result.returncode == 0, result.stderr
    [call] = machine.compose_calls()
    assert f"DOCKER_CONFIG={folder} " in call


def test_folders_of_ones_own_are_used_after_sudo(machine: Machine):
    own = {name: str(machine.cwd / "own" / name) for name in FOLDER_VARIABLES}
    variables = {**own, "STUB_USER": "root", "SUDO_USER": "newcomer"}
    result = machine.pipe("install.sh", **variables)
    assert result.returncode == 0, result.stderr
    [call] = machine.compose_calls()
    assert f"root|{own['XDG_CACHE_HOME']}/rveng-src/{SUBDIR}|" in call
    for name in ("DOCKER_CONFIG", "BUILDX_CONFIG"):
        assert f"{name}={own[name]} " in call


@pytest.mark.parametrize(
    "manager, packages, tools, command",
    [
        (
            "pacman",
            ["docker",
             "docker-buildx",
             "docker-compose"],
            ["systemctl"],
            "systemctl enable docker"
        ),
        (
            "zypper",
            ["docker",
             "docker-buildx",
             "docker-compose"],
            ["systemctl"],
            "systemctl enable docker"
        ),
        (
            "apk",
            ["docker",
             "docker-cli-compose"],
            ["rc-service",
             "rc-update"],
            "rc-update add docker default"
        ),
    ]
)
def test_install_gets_docker_where_the_script_of_docker_does_not_run(
    machine: Machine,
    manager: str,
    packages: list[str],
    tools: list[str],
    command: str
):
    machine.remove("docker")
    machine.add(manager, *tools)
    machine.set("compose", "missing")
    machine.set("compose-package", packages[-1])
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.requested_packages() == packages
    assert machine.compose_calls() == _up("root", machine.clone)
    assert [call for call in machine.calls() if call.endswith(command)]
    assert not [call for call in machine.calls() if "get.docker.com" in call]


@pytest.mark.parametrize(
    "usermod, joined",
    [("there",
      "usermod -aG docker learner"),
     ("missing",
      "addgroup learner docker")]
)
@pytest.mark.parametrize("as_root", ["sudo", "doas"])
def test_the_user_joins_the_group_of_docker_with_the_tools_of_root(
    machine: Machine,
    as_root: str,
    usermod: str,
    joined: str
):
    machine.remove("docker")
    machine.remove("sudo")
    machine.add(as_root, "addgroup")
    machine.set("usermod", usermod)
    for tool in ("usermod", "addgroup"):
        machine.move(tool, machine.sbin)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert f"root|{machine.cwd}|{joined}" in machine.calls()


def test_install_goes_on_where_the_user_cannot_join_the_group(machine: Machine):
    machine.remove("docker")
    machine.set("usermod", "missing")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


@pytest.mark.parametrize(
    "manager, packages, asked_for",
    [
        ("apt-get",
         "docker.io docker-cli",
         ["docker.io",
          "docker-cli"]),
        ("apt-get",
         "docker.io",
         ["docker.io",
          "docker-cli",
          "docker.io"]),
        ("dnf",
         "moby-engine",
         ["moby-engine"]),
        ("dnf",
         "docker",
         ["moby-engine",
          "docker"]),
    ]
)
@pytest.mark.parametrize("script", [REFUSE_THE_DISTRIBUTION, None])
def test_install_takes_the_packages_when_the_script_of_docker_fails(
    machine: Machine,
    script: str | None,
    manager: str,
    packages: str,
    asked_for: list[str]
):
    machine.remove("docker")
    machine.add(manager, "systemctl")
    machine.set("docker-packages", packages)
    if script is None:
        (machine.state / "docker-script").unlink()
    else:
        machine.set("docker-script", script)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.requested_packages() == asked_for
    assert machine.compose_calls() == _up("root", machine.clone)


@pytest.mark.parametrize(
    "client, asked_for",
    [(["wget"],
      []),
     ([],
      ["docker.io",
       "docker-cli"])],
    ids = ["wget",
           "no client"]
)
def test_install_gets_docker_without_curl(
    machine: Machine,
    client: list[str],
    asked_for: list[str]
):
    machine.remove("docker")
    machine.remove("curl")
    machine.add("apt-get", "systemctl", *client)
    machine.set("docker-packages", "docker.io docker-cli")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert "get-docker.sh" not in result.stderr
    assert machine.requested_packages() == asked_for
    assert machine.compose_calls() == _up("root", machine.clone)
    assert ("rveng is running" in result.stderr) is (client == ["wget"])


@pytest.mark.parametrize(
    "candidates, taken",
    [
        ("docker-compose-v2 2.40.3+ds1\ndocker-compose 1.29.2-6",
         True),
        ("docker-compose 1:5.0.1-1",
         True),
        ("docker-compose 10.2.0-1",
         True),
        ("docker-compose 1.29.2-3",
         False),
        ("docker-compose (none)",
         False),
        ("",
         False),
    ]
)
def test_the_packages_of_apt_are_only_taken_with_compose_2(
    machine: Machine,
    candidates: str,
    taken: bool
):
    machine.remove("docker")
    machine.add("apt-get", "systemctl")
    machine.set("compose-candidates", candidates)
    machine.set("docker-packages", "docker.io")
    machine.set("docker-script", REFUSE_THE_DISTRIBUTION)
    result = machine.pipe("install.sh")
    assert (result.returncode == 0) is taken, result.stderr
    assert (machine.requested_packages() != []) is taken
    assert ("Docker install failed; try again, or" in result.stderr) is not taken


def test_the_script_of_docker_gets_another_try_where_apt_has_no_compose_2(
    machine: Machine
):
    machine.remove("docker")
    machine.add("apt-get")
    machine.set("compose-candidates", "docker-compose 1.29.2-3")
    machine.set("docker-script", "exit 100\n")
    assert machine.pipe("install.sh").returncode != 0
    machine.set("docker-script", "")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


@pytest.mark.parametrize(
    "ends_with, kept",
    [("exit 100",
      set()),
     ("",
      {"docker.list"})]
)
def test_only_what_a_failed_script_of_docker_wrote_leaves_the_package_sources(
    machine: Machine,
    ends_with: str,
    kept: set[str]
):
    machine.remove("docker")
    mine = machine.cwd / "docker.sources"
    mine.touch()
    os.utime(mine, (0, 0))
    machine.set("docker-script", f"{AGE_THE_SCRIPT}touch docker.list\n{ends_with}\n")
    machine.run_without_the_last_line(
        "install.sh",
        'DOCKER_SOURCES="docker.*"\nmake_tmp_dir\nrun_docker_script || true\n'
    )
    assert {file.name for file in machine.cwd.iterdir()} == {mine.name, *kept}


def test_a_docker_that_the_script_leaves_in_spite_of_an_error_is_used(machine: Machine):
    machine.remove("docker")
    machine.add("apt-get")
    machine.set("docker-script", END_WITH_AN_ERROR)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.requested_packages() == []
    assert machine.compose_calls() == _up("root", machine.clone)


def test_install_goes_on_when_apt_complains_about_another_package(machine: Machine):
    machine.remove("docker")
    machine.remove("git")
    machine.add("apt-get", "systemctl")
    machine.set("compose", "missing")
    machine.set("compose-package", "docker-compose")
    machine.set("docker-packages", "docker.io docker-cli")
    machine.set("docker-script", "exit 100\n")
    machine.set("package-status", "100")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


def test_install_does_not_take_podman_for_docker(machine: Machine):
    machine.remove("docker")
    machine.add("dnf")
    machine.set("docker-packages", "none")
    machine.set("docker-script", REFUSE_THE_DISTRIBUTION)
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert "install it as https://docs.docker.com/engine/install/ says" in result.stderr
    assert machine.requested_packages() == ["moby-engine"]


def test_a_docker_that_is_podman_is_used_where_it_works(machine: Machine):
    machine.set("engine", PODMAN)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert "docker is podman" not in result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "name, value",
    [
        ("daemon",
         "stopped"),
        ("compose",
         "missing"),
        ("up-status",
         "1"),
        ("app",
         "silent")
    ]
)
def test_a_docker_that_is_podman_is_named_where_it_does_not_work(
    machine: Machine,
    name: str,
    value: str
):
    machine.add("apt-get")
    machine.set("compose-package", "none")
    machine.set("engine", PODMAN)
    machine.set(name, value)
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    advice = "Remove the package podman-docker, then re-run to get Docker itself"
    assert "x docker is podman on this machine, and" in result.stderr
    assert result.stderr.endswith(f"{advice}\nx install failed\n")


@pytest.mark.parametrize("daemon, user", [("ready", "learner"), ("root-only", "root")])
def test_docker_from_snap_gets_a_clone_that_it_can_open(
    machine: Machine,
    daemon: str,
    user: str
):
    machine.move("docker", machine.snap)
    machine.set("daemon", daemon)
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up(user, machine.visible_clone)
    assert f"so the clone goes into {machine.home}/rveng-cache\n" in result.stderr
    assert "once this user is in the docker group" not in result.stderr
    for command in COMPOSE_COMMAND.findall(result.stderr):
        pasted = machine.paste(command)
        assert pasted.returncode == 0, pasted.stderr
    cache = machine.home / "rveng-cache"
    assert [there.name for there in cache.iterdir()] == ["rveng-src"]
    assert not (machine.home / ".cache").exists()


def test_a_cache_that_docker_from_snap_can_open_is_used(machine: Machine):
    machine.move("docker", machine.snap)
    cache = machine.home / "files"
    result = machine.pipe("install.sh", XDG_CACHE_HOME = str(cache))
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", cache / "rveng-src" / SUBDIR)
    assert not (machine.home / "rveng-cache").exists()


def test_a_clone_that_docker_from_snap_cannot_open_is_named(machine: Machine):
    machine.move("docker", machine.snap)
    result = machine.run(machine.project / "install.sh")
    assert result.returncode != 0
    assert f"x Docker from snap cannot open {machine.project}. Move" in result.stderr
    assert machine.compose_calls() == []


def test_a_clone_stays_where_docker_from_snap_can_open_it(machine: Machine):
    machine.move("docker", machine.snap)
    machine.set("snap-opens", str(machine.project))
    result = machine.run(machine.project / "install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.project)
    assert not (machine.home / "rveng-cache").exists()


def test_the_docker_of_snap_is_started_by_snap(machine: Machine):
    machine.move("docker", machine.snap)
    machine.add("snap", "systemctl")
    machine.set("daemon", "stopped")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert f"root|{machine.cwd}|snap start docker" in machine.calls()
    assert machine.compose_calls() == _up("root", machine.visible_clone)


def test_nothing_of_root_is_left_where_sudo_keeps_the_home(machine: Machine):
    machine.set("daemon", "root-only")
    machine.set("kept-by-sudo", "HOME")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)
    assert not (machine.home / ".docker").exists()


@pytest.mark.parametrize(
    "cloned, theirs, whose, needed",
    [
        (True,
         [".cache"],
         "root",
         ".cache"),
        (False,
         [".cache/rveng-src"],
         "root",
         ".cache/rveng-src"),
        (False,
         [".cache",
          ".cache/rveng-src"],
         "root",
         ".cache"),
        (
            False,
            [".cache/rveng-src/.git/objects/.theirs"],
            "somebody else",
            ".cache/rveng-src"
        ),
    ],
    ids = [
        "for the script of docker",
        "clone",
        "with others in it",
        "where git writes"
    ]
)
def test_one_command_gives_back_the_folders_that_are_needed(
    tmp_path: Path,
    cloned: bool,
    theirs: list[str],
    whose: str,
    needed: str
):
    machine = Machine(tmp_path / "my machine")
    if cloned:
        machine.remove("docker")
        machine.cwd = machine.project
    folders = [machine.home / folder for folder in theirs]
    result = machine.pipe("install.sh", **machine.leave_to_somebody_else(*folders))
    [(said, command)] = GIVE_BACK.findall(result.stderr)
    expected = ["sudo", "chown", "-R", "learner", str(machine.home / needed)]
    assert result.returncode != 0
    assert said == whose
    assert shlex.split(command) == expected
    assert machine.compose_calls() == []


@pytest.mark.parametrize(
    "owner, tools, whose, as_root",
    [
        ("root",
         ["doas"],
         "root",
         "doas"),
        ("root",
         [],
         "root",
         "as root:"),
        ("UNKNOWN",
         ["sudo"],
         "somebody else",
         "sudo"),
    ],
    ids = ["doas",
           "neither",
           "without a name"]
)
def test_the_command_says_whose_the_folders_are_and_who_gives_them_back(
    machine: Machine,
    owner: str,
    tools: list[str],
    whose: str,
    as_root: str
):
    machine.remove("sudo")
    machine.add(*tools)
    machine.set("owner", owner)
    cache = machine.home / ".cache"
    result = machine.pipe("install.sh", **machine.leave_to_somebody_else(cache))
    command = f"{as_root} chown -R learner {cache}"
    assert GIVE_BACK.findall(result.stderr) == [(whose, command)]


@pytest.mark.parametrize(
    "cloned, variable, folder",
    [
        (True,
         "THEIRS",
         ".cache/rveng-src"),
        (False,
         "THEIRS",
         f".cache/rveng-src/{SUBDIR}/of-a-container"),
        (False,
         "THEIRS",
         ".cache/other"),
        (False,
         "THEIRS",
         ".docker"),
        (False,
         "SHARED",
         ".cache"),
    ],
    ids = [
        "a clone that is not used",
        "what a container leaves in the clone",
        "a neighbor in the cache",
        "a folder of docker while compose works",
        "one that others share"
    ]
)
def test_a_folder_that_the_installer_can_do_without_does_not_stop_it(
    machine: Machine,
    cloned: bool,
    variable: str,
    folder: str
):
    machine.add_clone()
    git = machine.home / ".cache/rveng-src/.git"
    git.mkdir()
    (git / "read-only").touch(mode = 0o400)
    (git / "link").symlink_to(OF_SOMEBODY_ELSE)
    if cloned:
        machine.remove("docker")
        machine.cwd = machine.project
    machine.leave_to_somebody_else(machine.home / folder)
    result = machine.pipe("install.sh", **{variable: str(machine.home / folder)})
    assert result.returncode == 0, result.stderr


def test_a_cache_for_docker_from_snap_of_somebody_else_is_named(machine: Machine):
    machine.move("docker", machine.snap)
    cache = machine.home / "rveng-cache"
    result = machine.pipe("install.sh", **machine.leave_to_somebody_else(cache))
    command = f"sudo chown -R learner {cache}"
    assert GIVE_BACK.findall(result.stderr) == [("root", command)]


@pytest.mark.parametrize("name", [".docker", "my settings"])
def test_one_command_also_gives_back_the_files_in_the_folder_of_docker(
    machine: Machine,
    name: str
):
    folders = [machine.home / ".cache", machine.home / name]
    (folders[1] / "buildx").mkdir(parents = True)
    machine.set("uid", UID_OF_SOMEBODY_ELSE)
    variables = machine.leave_to_somebody_else(folders[0])
    if name != ".docker":
        variables["DOCKER_CONFIG"] = str(folders[1])
    result = machine.pipe("install.sh", **variables)
    [(whose, command)] = GIVE_BACK.findall(result.stderr)
    expected = ["sudo", "chown", "-R", "learner", *map(str, folders)]
    assert whose == "root"
    assert shlex.split(command) == expected


def test_the_command_is_shown_in_the_color_of_an_error(machine: Machine):
    cache, settings = machine.home / ".cache", machine.home / ".docker"
    for folder in (cache, settings / "buildx"):
        folder.mkdir(parents = True)
    machine.set("uid", UID_OF_SOMEBODY_ELSE)
    machine.set("bash-env", f"{SEVERAL_OWNERS}THEIRS='{cache}'\n")
    shown = machine.run_without_the_last_line(
        "install.sh",
        'RED="<" RESET=">"; (main) </dev/null 2>&1 || true\n'
    )
    command = f"sudo chown -R learner {cache} {settings}"
    [line] = [line for line in shown.splitlines() if "chown" in line]
    assert re.fullmatch(f"  <x [^<>]+  {re.escape(command)}>", line)


@pytest.mark.parametrize(
    "daemon, named",
    [("ready",
      True),
     ("root-only",
      False)],
    ids = ["as learner",
           "as root"]
)
def test_the_folder_of_docker_is_named_where_compose_does_not_start(
    machine: Machine,
    daemon: str,
    named: bool
):
    settings = machine.home / ".docker"
    machine.add("apt-get")
    machine.set("compose", "missing")
    machine.set("daemon", daemon)
    result = machine.pipe("install.sh", **machine.leave_to_somebody_else(settings))
    command = f"sudo chown -R learner {settings}"
    assert GIVE_BACK.findall(result.stderr) == ([("root", command)] if named else [])
    assert (result.returncode != 0) is named
    assert (machine.requested_packages() == []) is named


@needs_folders_of_somebody_else
def test_a_link_to_a_folder_of_somebody_else_is_no_part_of_the_home(machine: Machine):
    cache = machine.home / ".cache"
    cache.symlink_to(OF_SOMEBODY_ELSE)
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert f"cannot write to {cache}; give the folder back" in result.stderr


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "daemon, named",
    [("ready",
      True),
     ("root-only",
      False)],
    ids = ["as learner",
           "as root"]
)
def test_files_of_somebody_else_are_named_when_the_build_fails(
    machine: Machine,
    daemon: str,
    named: bool
):
    settings = machine.home / ".docker"
    (settings / "buildx").mkdir(parents = True)
    machine.set("daemon", daemon)
    machine.set("uid", UID_OF_SOMEBODY_ELSE)
    machine.set("up-status", "17")
    result = machine.pipe("install.sh")
    said = "x rveng could not be built and started; parts of your home"
    expected = [("somebody else", f"sudo chown -R learner {settings}")]
    assert result.returncode == (1 if named else 17)
    assert (said in result.stderr) is named
    assert GIVE_BACK.findall(result.stderr) == (expected if named else [])


@pytest.mark.parametrize(
    "name",
    [r"CORP\jane",
     UID_OF_SOMEBODY_ELSE],
    ids = ["from a domain",
           "without a name"]
)
@pytest.mark.parametrize("theirs", [".cache", ".docker/buildx"])
def test_the_command_names_whoever_gets_the_folders_back(
    machine: Machine,
    theirs: str,
    name: str
):
    machine.set("uid", UID_OF_SOMEBODY_ELSE)
    machine.set("up-status", "17")
    folders = machine.leave_to_somebody_else(machine.home / theirs)
    result = machine.pipe("install.sh", STUB_USER = name, **folders)
    [(_, command)] = GIVE_BACK.findall(result.stderr)
    before_the_folders, *_ = command.split(f" {machine.home}", 1)
    assert shlex.split(before_the_folders) == ["sudo", "chown", "-R", name]


@needs_folders_of_somebody_else
@pytest.mark.parametrize(
    "user, uid, settings",
    [
        ("learner",
         str(os.geteuid()),
         "home/.docker"),
        ("learner",
         UID_OF_SOMEBODY_ELSE,
         "settings"),
        ("root",
         "0",
         "home/.docker"),
    ],
    ids = ["ones own",
           "outside of the home",
           "root"]
)
def test_nothing_has_to_be_given_back_when_the_build_fails_over_something_else(
    machine: Machine,
    user: str,
    uid: str,
    settings: str
):
    folder = machine.home.parent / settings
    (folder / "buildx").mkdir(parents = True)
    machine.set("uid", uid)
    machine.set("up-status", "17")
    variables = {"STUB_USER": user, "DOCKER_CONFIG": str(folder)}
    result = machine.pipe("install.sh", **variables)
    assert result.returncode == 17
    assert GIVE_BACK.findall(result.stderr) == []


@pytest.mark.parametrize("before", ["unset HOME", "export HOME="])
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_scripts_find_the_home_where_nothing_names_it(
    machine: Machine,
    script: str,
    before: str
):
    machine.set("bash-env", before)
    home = machine.paste("unset HOME; echo ~").stdout.strip()
    show = 'env | grep ^HOME=; echo "$CACHE_DIR"\n'
    shown = machine.run_without_the_last_line(script, show)
    assert shown == f"HOME={home}\n{home}/.cache\n"


def test_the_pacman_game_of_debian_is_no_package_manager(machine: Machine):
    machine.remove("docker")
    machine.add("apt-get", "pacman")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert not [call for call in machine.calls() if "|pacman " in call]


@pytest.mark.parametrize(
    "manager, asked_for",
    [
        ("apt-get",
         ["docker-compose-plugin"]),
        ("apt-get",
         ["docker-compose-plugin",
          "docker-compose-v2"]),
        ("apt-get",
         ["docker-compose-plugin",
          "docker-compose-v2",
          "docker-compose"]),
        ("dnf",
         ["docker-compose-plugin"]),
        ("dnf",
         ["docker-compose-plugin",
          "docker-compose"]),
        ("pacman",
         ["docker-compose"]),
        ("zypper",
         ["docker-compose"]),
        ("apk",
         ["docker-cli-compose"]),
    ]
)
def test_install_finds_compose_under_the_name_it_has(
    machine: Machine,
    manager: str,
    asked_for: list[str]
):
    machine.add(manager)
    machine.set("compose", "missing")
    machine.set("compose-package", asked_for[-1])
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.requested_packages() == asked_for
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_install_without_compose_says_what_is_missing(machine: Machine):
    machine.add("apt-get")
    machine.set("compose", "missing")
    machine.set("compose-package", "none")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert "Docker Compose v2 plugin" in result.stderr
    assert "and a current buildx" in result.stderr
    assert "there is no package called docker-compose" in result.stderr
    assert machine.compose_calls() == []


@pytest.mark.parametrize(
    "there, tool",
    [(["sudo"],
      "sudo"),
     (["doas"],
      "doas"),
     (["sudo",
       "doas"],
      "sudo")]
)
def test_install_keeps_the_port_when_it_needs_root(
    machine: Machine,
    there: list[str],
    tool: str
):
    machine.remove("sudo")
    machine.add(*there)
    machine.set("daemon", "root-only")
    result = machine.pipe("install.sh", "--port", "41234")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone, 41234)
    shown = COMPOSE_COMMAND.findall(result.stderr)
    assert shown
    assert all(command.startswith(f"{tool} docker ") for command in shown)
    assert f"running docker through {tool}\n" in result.stderr
    assert f"docker works without {tool} once this user is in the docker" in result.stderr


@pytest.mark.parametrize(
    "system, complaint",
    [
        ("MINGW64_NT-10.0-22631",
         "Windows unsupported. Use WSL2 with Docker."),
        ("FreeBSD",
         "unsupported OS: FreeBSD"),
    ]
)
def test_a_system_that_is_not_supported_is_named(
    machine: Machine,
    system: str,
    complaint: str
):
    machine.become(system)
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert f"x {complaint}\n" in result.stderr


def test_macos_gets_git_from_homebrew(machine: Machine):
    machine.become("Darwin")
    machine.remove("git")
    machine.add("brew")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    [call] = [call for call in machine.calls() if "|brew " in call]
    assert call == "learner|/|brew install git ca-certificates"
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_on_macos_docker_is_left_to_the_user(machine: Machine):
    machine.become("Darwin")
    machine.remove("docker")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert "Install Docker Desktop for Mac" in result.stderr
    assert _calls_beside_id(machine) == [f"learner|{machine.cwd}|uname -s"]


def test_asking_for_help_starts_nothing(machine: Machine):
    result = machine.pipe("install.sh", "--help")
    assert result.returncode == 0, result.stderr
    assert "./install.sh [options]" in result.stderr
    assert _calls_beside_id(machine) == []


def test_the_port_may_be_set_in_the_environment(machine: Machine):
    result = machine.pipe("install.sh", RVENG_PORT = "41234")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone, 41234)


@pytest.mark.parametrize(
    "option, complaint",
    [
        (["--port"],
         "--port needs a value"),
        (["--port="],
         "the port has to be a number"),
        (["--port",
          "http"],
         "the port has to be a number"),
        (["--prt",
          "41234"],
         "unknown option: --prt (try --help)"),
    ]
)
def test_an_option_that_cannot_be_used_installs_nothing(
    machine: Machine,
    option: list[str],
    complaint: str
):
    result = machine.pipe("install.sh", *option)
    assert result.returncode != 0
    assert f"x {complaint}\n" in result.stderr
    assert machine.compose_calls() == []


def test_install_starts_a_stopped_daemon(machine: Machine):
    machine.set("daemon", "stopped")
    machine.add("systemctl")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


@pytest.mark.parametrize(
    "daemon, reason",
    [
        ("stopped",
         "daemon is not running"),
        ("root-only",
         "may not use the Docker socket"),
    ]
)
def test_install_says_why_docker_cannot_be_used(
    machine: Machine,
    daemon: str,
    reason: str
):
    machine.set("daemon", daemon)
    machine.remove("sudo")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert reason in result.stderr
    assert machine.compose_calls() == []


def test_install_announces_an_app_that_answers(machine: Machine):
    result = machine.pipe("install.sh")
    assert "rveng is running" in result.stderr
    assert "install failed" not in result.stderr
    assert result.stderr.endswith(f"docs: {ON_GITHUB}/{SUBDIR}\n")


@pytest.mark.parametrize(
    "caller, tool, user",
    [
        ({},
         "",
         "learner"),
        ({
            "SUDO_USER": "newcomer"
        },
         "",
         "learner"),
        ({
            "DOAS_USER": "newcomer"
        },
         "",
         "learner"),
        ({
            "STUB_USER": "root"
        },
         "",
         "root"),
        ({
            "STUB_USER": "root",
            "SUDO_USER": "root"
        },
         "",
         "root"),
        ({
            "STUB_USER": "root",
            "SUDO_USER": "learner"
        },
         "sudo",
         "learner"),
        ({
            "STUB_USER": "root",
            "DOAS_USER": "learner"
        },
         "doas",
         "learner"),
    ],
    ids = [
        "learner",
        "newcomer becomes learner with sudo",
        "newcomer becomes learner with doas",
        "root",
        "root types sudo",
        "learner types sudo",
        "learner types doas"
    ]
)
def test_whoever_ran_the_installer_can_paste_what_it_shows(
    tmp_path: Path,
    caller: dict[str,
                 str],
    tool: str,
    user: str
):
    machine = Machine(tmp_path / "my machine")
    machine.add("doas", "just")
    machine.set("just", "new")
    result = machine.pipe("install.sh", **caller)
    shown = COMPOSE_COMMAND.findall(result.stderr)
    actions = [command.split("compose.yml ")[-1] for command in shown]
    assert actions == ["down", "logs -f"]
    for command, action in zip(shown, actions, strict = True):
        assert command.startswith(f"{tool} docker ".lstrip())
        assert f"{machine.clone}/compose.yml" in shlex.split(command)
        machine.paste(command, STUB_USER = user)
        there = f"docker compose -f {machine.clone}/compose.yml {action}"
        runs_it = "root" if tool else user
        assert machine.calls()[-1] == f"{runs_it}|{machine.cwd}|{there}"
    assert ("&& just" in result.stderr) is (tool == "")


def test_just_is_only_named_where_it_can_read_the_justfile(machine: Machine):
    assert "&& just" not in machine.pipe("install.sh").stderr
    machine.add("just")
    machine.set("just", "old")
    assert "&& just" not in machine.pipe("install.sh").stderr
    machine.set("just", "new")
    assert "&& just" in machine.pipe("install.sh").stderr


@pytest.mark.parametrize("proxy", ["", DEAD_PROXY], ids = ["direct", "proxy"])
@pytest.mark.parametrize(
    "tool, program",
    [("curl",
      "curl"),
     ("wget",
      "wget"),
     ("wget",
      "busybox")]
)
def test_install_tells_if_the_app_answers_with_every_http_client(
    machine: Machine,
    app_port: int,
    tool: str,
    program: str,
    proxy: str
):
    client = shutil.which(program)
    if client is None:
        pytest.skip(f"needs {program} on PATH")
    machine.remove("curl")
    (machine.bin / tool).symlink_to(client)
    for port, running in ((app_port, True), (CLOSED_PORT, False)):
        result = machine.pipe("install.sh", f"--port={port}", http_proxy = proxy)
        assert (result.returncode == 0) is running, result.stderr
        assert ("rveng is running" in result.stderr) is running


def test_install_fails_when_the_app_never_answers(machine: Machine):
    machine.set("app", "silent")
    result = machine.pipe("install.sh")
    assert result.returncode != 0
    assert f"docker compose -f {machine.clone}/compose.yml logs\n" in result.stderr
    assert "rveng is running" not in result.stderr


def test_install_that_cannot_check_the_app_says_so(machine: Machine):
    machine.remove("curl")
    result = machine.run(machine.project / "install.sh")
    assert result.returncode == 0, result.stderr
    assert "not checked" in result.stderr
    assert "rveng is running" not in result.stderr


@needs_folders_of_somebody_else
def test_failed_build_ends_the_install_with_its_status(machine: Machine):
    machine.set("up-status", "17")
    result = machine.pipe("install.sh")
    assert result.returncode == 17
    assert result.stderr.count("install failed") == 1


def test_piped_uninstall_leaves_another_compose_project_alone(machine: Machine):
    machine.add_clone()
    machine.add_other_project()
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", machine.clone)
    assert f"removed {machine.home}/.cache/rveng-src\n" in result.stderr
    assert "rveng removed" in result.stderr
    assert not machine.clone.exists()


def test_uninstall_saved_beside_another_compose_project_leaves_it_alone(
    machine: Machine
):
    machine.add_clone()
    machine.add_other_project()
    shutil.copy2(ROOT / "uninstall.sh", machine.cwd)
    machine.run(machine.cwd / "uninstall.sh")
    assert machine.compose_calls() == _down("learner", machine.clone)


@pytest.mark.parametrize(
    "option, status, answer",
    [
        ("--help",
         0,
         "./uninstall.sh\n"),
        ("-h",
         0,
         "volumes\nwith your progress"),
        ("--dry-run",
         1,
         "x unknown option: --dry-run (try --help)\n"),
        ("help",
         1,
         "x unknown option: help (try --help)\n"),
    ]
)
def test_uninstall_with_any_option_deletes_nothing(
    machine: Machine,
    option: str,
    status: int,
    answer: str
):
    machine.add_clone()
    result = machine.pipe("uninstall.sh", option)
    assert result.returncode == status, result.stderr
    assert answer in result.stderr
    assert not (machine.state / "log").exists()
    assert machine.clone.exists()


@pytest.mark.parametrize(
    "variables",
    [{},
     {
         "HOME": "/home/of/root"
     },
     {
         "XDG_CACHE_HOME": "/somewhere/else"
     }],
    ids = ["",
           "another home",
           "another cache"]
)
@pytest.mark.parametrize("cache", [".cache", "rveng-cache"])
def test_uninstall_deletes_the_cached_clone_it_runs_from(
    machine: Machine,
    cache: str,
    variables: dict[str,
                    str]
):
    clone = machine.home / cache / "rveng-src" / SUBDIR
    shutil.copytree(machine.project, clone)
    result = machine.run(clone / "uninstall.sh", **variables)
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", clone)
    assert not clone.exists()


@pytest.mark.parametrize("piped", [True, False], ids = ["piped", "in the clone"])
def test_uninstall_reaches_docker_from_snap_from_a_hidden_clone(
    machine: Machine,
    piped: bool
):
    machine.add_clone()
    machine.move("docker", machine.snap)
    if piped:
        result = machine.pipe("uninstall.sh")
    else:
        result = machine.run(machine.clone / "uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", machine.clone)
    assert not machine.clone.exists()


def test_uninstall_deletes_the_clones_in_every_cache(machine: Machine):
    caches = [machine.home / name for name in (".cache", "rveng-cache", "files")]
    for cache in caches:
        shutil.copytree(machine.project, cache / "rveng-src" / SUBDIR)
    result = machine.pipe("uninstall.sh", XDG_CACHE_HOME = str(caches[-1]))
    assert result.returncode == 0, result.stderr
    assert {there.name for there in machine.home.iterdir()} == {".cache", "files"}
    for cache in caches:
        assert f"removed {cache}/rveng-src\n" in result.stderr
        assert not (cache / "rveng-src").exists()


def test_piped_uninstall_finds_the_clone_that_sudo_put_into_the_home(machine: Machine):
    machine.add_clone()
    result = machine.pipe("uninstall.sh", XDG_CACHE_HOME = "/somewhere/else")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", machine.clone)
    assert not machine.clone.exists()


def test_uninstall_leaves_a_clone_outside_of_the_cache(machine: Machine):
    mine = machine.cwd / "rveng-src" / SUBDIR
    shutil.copytree(machine.project, mine)
    result = machine.run(mine / "uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", mine)
    assert {file.name for file in mine.iterdir()} == set(PROJECT_FILES)


def test_uninstall_deletes_what_a_killed_install_left(machine: Machine):
    machine.add_clone()
    cache = machine.home / ".cache"
    for name in ("rveng-src.part", "rveng-build.x7Qk2p", "someone-else"):
        (cache / name).mkdir()
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert [kept.name for kept in cache.iterdir()] == ["someone-else"]


@pytest.mark.parametrize("cache", [".cache", "rveng-cache"])
def test_uninstall_names_a_clone_that_was_kept_and_leaves_it(
    machine: Machine,
    cache: str
):
    machine.add_clone()
    kept = machine.home / cache / "rveng-src.20261227-162230"
    kept.mkdir(parents = True)
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert result.stderr.count(f"kept {kept}, which may hold your own work") == 1
    assert kept.exists()


@pytest.mark.parametrize("tool", ["sudo", "doas"])
def test_uninstall_becomes_root_when_it_has_to(machine: Machine, tool: str):
    machine.add_clone()
    machine.remove("sudo")
    machine.add(tool)
    machine.set("daemon", "root-only")
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert f"running docker through {tool}\n" in result.stderr
    assert machine.compose_calls() == _down("root", machine.clone)


@pytest.mark.parametrize(
    "name, value, user, reason",
    [
        ("daemon",
         "stopped",
         "learner",
         "Docker cannot be reached"),
        ("daemon",
         "stopped",
         "root",
         "Docker cannot be reached"),
        ("down-status",
         "1",
         "learner",
         "could not remove the stack of compose.yml"),
    ],
    ids = ["stopped",
           "stopped for root",
           "refused"]
)
def test_failed_uninstall_says_why_and_keeps_the_clone(
    machine: Machine,
    name: str,
    value: str,
    user: str,
    reason: str
):
    machine.add_clone()
    machine.set(name, value)
    result = machine.pipe("uninstall.sh", STUB_USER = user)
    assert result.returncode != 0
    assert reason in result.stderr
    assert "running docker through" not in result.stderr
    assert "rveng removed" not in result.stderr
    assert (machine.clone / "compose.yml").exists()


@needs_folders_of_somebody_else
def test_uninstall_that_cannot_delete_the_clone_does_not_claim_success(
    machine: Machine
):
    machine.add_clone()
    locked = machine.clone / "locked"
    locked.mkdir()
    (locked / "file").touch()
    locked.chmod(0o555)
    result = machine.pipe("uninstall.sh")
    locked.chmod(0o755)
    assert result.returncode != 0
    assert "rveng removed" not in result.stderr


def test_uninstall_without_docker_deletes_nothing(machine: Machine):
    machine.add_clone()
    machine.remove("docker")
    result = machine.pipe("uninstall.sh")
    assert result.returncode != 0
    assert "nothing was removed" in result.stderr
    assert "rveng removed" not in result.stderr
    assert (machine.clone / "compose.yml").exists()


@pytest.mark.parametrize("docker", [True, False], ids = ["docker", "no docker"])
def test_uninstall_that_finds_no_project_does_not_claim_success(
    machine: Machine,
    docker: bool
):
    if not docker:
        machine.remove("docker")
    result = machine.pipe("uninstall.sh")
    assert result.returncode != 0
    assert "rveng is neither here nor in" in result.stderr
    assert "rveng removed" not in result.stderr


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_compose_settings_of_the_shell_are_ignored(machine: Machine, script: str):
    machine.cwd = machine.project
    machine.pipe(
        script,
        COMPOSE_FILE = "/other.yml",
        COMPOSE_PROJECT_NAME = "other",
        COMPOSE_ENV_FILES = "/other.env"
    )
    calls = machine.compose_calls()
    assert calls
    assert not [call for call in calls if "other" in call]


@pytest.mark.parametrize("stack", ["compose.yml", "dev.compose.yml"])
def test_stack_can_only_be_reached_from_this_machine(stack: str):
    published = PUBLISHED.findall((ROOT / stack).read_text())
    assert published
    assert [p for p in published if not p.startswith("127.0.0.1:")] == []


def _commands_of(recipe: str) -> list[str]:
    """
    List the commands that a recipe of the justfile would run
    """
    shown = subprocess.run(
        ["just",
         "--dry-run",
         recipe],
        cwd = ROOT,
        capture_output = True,
        text = True,
        check = True
    )
    return shown.stderr.splitlines()


@needs_just
@pytest.mark.parametrize("recipe", ["up", "start", "dev-up", "dev-start"])
def test_starting_a_stack_builds_its_images(recipe: str):
    assert "--build" in _commands_of(recipe)[-1]


@needs_just
@pytest.mark.parametrize("recipe", ["test", "typecheck", "lint"])
def test_frontend_checks_install_their_packages_first(recipe: str):
    install, *checks = [c for c in _commands_of(recipe) if "pnpm" in c]
    assert install == "cd frontend && pnpm install --frozen-lockfile"
    assert checks
