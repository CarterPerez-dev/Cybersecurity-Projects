"""
©AngelaMos | 2026
test_scripts.py
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
STUB = Path(__file__).parent / "fixtures" / "stub_tool.sh"
PUBLISHED = re.compile(r'^\s+- "(\S+):80"$', re.MULTILINE)
PACKAGE_INSTALL = re.compile(r"\|(apt-get|dnf|zypper) install |\|pacman -S |\|apk add ")
CLOSED_PORT = 9
DEAD_PROXY = f"http://127.0.0.1:{CLOSED_PORT}"

needs_just = pytest.mark.skipif(
    shutil.which("just") is None,
    reason = "needs just on PATH"
)

SYSTEM_TOOLS = (
    "awk",
    "bash",
    "cat",
    "cp",
    "dirname",
    "env",
    "grep",
    "mkdir",
    "mktemp",
    "rm",
    "seq",
    "sh",
    "tr",
    "uname",
)
STUBBED_TOOLS = ("id", "sudo", "docker", "git", "curl", "sleep")
PROJECT_FILES = ("compose.yml", "dev.compose.yml", "install.sh", "uninstall.sh")

Finished = subprocess.CompletedProcess[str]


class Machine:
    """
    A throwaway home on which every outside tool is a stub
    """
    def __init__(self, root: Path) -> None:
        self.bin = root / "bin"
        self.state = root / "state"
        self.home = root / "home"
        self.cwd = root / "cwd"
        self.project = self.state / "rveng"
        self.clone = self.home / ".cache/rveng-src/PROJECTS/advanced/rveng"
        for folder in (self.bin, self.home, self.cwd, self.project):
            folder.mkdir(parents = True)
        for name in PROJECT_FILES:
            shutil.copy2(ROOT / name, self.project)
        for tool in SYSTEM_TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool) or tool)
        self.add(*STUBBED_TOOLS)
        self.set("daemon", "ready")
        self.set("compose", "installed")
        self.set("compose-package", "docker-compose-plugin")
        self.set("up-status", "0")
        self.set("down-status", "0")
        self.set("app", "answering")

    def add(self, *tools: str) -> None:
        for tool in tools:
            (self.bin / tool).symlink_to(STUB)

    def remove(self, tool: str) -> None:
        (self.bin / tool).unlink()

    def set(self, name: str, value: str) -> None:
        (self.state / name).write_text(value)

    def add_clone(self) -> None:
        shutil.copytree(self.project, self.clone)

    def add_other_project(self) -> None:
        layout = self.cwd / "infra" / "docker"
        layout.mkdir(parents = True)
        (layout / "api.dockerfile").touch()
        (self.cwd / "compose.yml").write_text("name: other\nservices: {}\n")

    def pipe(self, script: str, *args: str, **variables: str) -> Finished:
        text = (self.project / script).read_text()
        return self._bash(["-s", "--", *args], text, variables)

    def run(self, script: Path) -> Finished:
        return self._bash([str(script)], "", {})

    def _bash(self, args: list[str], stdin: str, variables: dict[str, str]) -> Finished:
        return subprocess.run(
            ["bash",
             *args],
            input = stdin,
            cwd = self.cwd,
            env = {
                "PATH": str(self.bin),
                "HOME": str(self.home),
                "STUB_DIR": str(self.state),
                **variables
            },
            capture_output = True,
            text = True,
            check = False,
            timeout = 60,
        )

    def calls(self) -> list[str]:
        return (self.state / "log").read_text().splitlines()

    def compose_calls(self) -> list[str]:
        return [
            c for c in self.calls() if " compose " in c and not c.endswith(" version")
        ]

    def requested_packages(self) -> list[str]:
        installs = [c for c in self.calls() if PACKAGE_INSTALL.search(c)]
        words = [word for call in installs for word in call.split()]
        return [word for word in words if word.startswith("docker")]


def _up(user: str, folder: Path, port: int = 8790) -> list[str]:
    settings = f"NGINX_HOST_PORT={port}"
    return [f"{user}|{folder}|{settings} docker compose up -d --build"]


def _down(user: str, folder: Path) -> list[str]:
    options = "down -v --rmi local --remove-orphans"
    return [
        f"{user}|{folder}|docker compose -f {name} {options}"
        for name in ("compose.yml", "dev.compose.yml")
    ]


@pytest.fixture()
def machine(tmp_path: Path) -> Machine:
    return Machine(tmp_path)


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


def test_install_carries_on_after_it_had_to_install_git(machine: Machine):
    machine.remove("git")
    machine.add("apt-get")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("learner", machine.clone)


def test_install_finishes_on_a_machine_without_docker(machine: Machine):
    machine.remove("docker")
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone)


@pytest.mark.parametrize(
    "manager, packages, tools, commands",
    [
        (
            "pacman",
            ["docker",
             "docker-buildx",
             "docker-compose"],
            ["systemctl",
             "usermod"],
            ["systemctl enable docker",
             "usermod -aG docker learner"]
        ),
        (
            "zypper",
            ["docker",
             "docker-buildx",
             "docker-compose"],
            ["systemctl",
             "usermod"],
            ["systemctl enable docker",
             "usermod -aG docker learner"]
        ),
        (
            "apk",
            ["docker",
             "docker-cli-compose"],
            ["rc-service",
             "rc-update",
             "addgroup"],
            ["rc-update add docker default",
             "addgroup learner docker"]
        ),
    ]
)
def test_install_gets_docker_where_the_script_of_docker_does_not_run(
    machine: Machine,
    manager: str,
    packages: list[str],
    tools: list[str],
    commands: list[str]
):
    machine.remove("docker")
    machine.add(manager, *tools)
    machine.set("compose", "missing")
    machine.set("compose-package", packages[-1])
    result = machine.pipe("install.sh")
    assert result.returncode == 0, result.stderr
    assert machine.requested_packages() == packages
    assert machine.compose_calls() == _up("root", machine.clone)
    for command in commands:
        assert [call for call in machine.calls() if call.endswith(command)], command
    assert not [call for call in machine.calls() if "get.docker.com" in call]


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
    assert machine.compose_calls() == []


def test_install_keeps_the_port_when_it_needs_sudo(machine: Machine):
    machine.set("daemon", "root-only")
    result = machine.pipe("install.sh", "--port", "41234")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _up("root", machine.clone, 41234)
    assert "sudo docker compose down" in result.stderr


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
    assert "docker compose logs" in result.stderr
    assert "rveng is running" not in result.stderr


def test_install_that_cannot_check_the_app_says_so(machine: Machine):
    machine.remove("curl")
    result = machine.run(machine.project / "install.sh")
    assert result.returncode == 0, result.stderr
    assert "not checked" in result.stderr
    assert "rveng is running" not in result.stderr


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
    assert not machine.clone.exists()


def test_uninstall_saved_beside_another_compose_project_leaves_it_alone(
    machine: Machine
):
    machine.add_clone()
    machine.add_other_project()
    shutil.copy2(ROOT / "uninstall.sh", machine.cwd)
    machine.run(machine.cwd / "uninstall.sh")
    assert machine.compose_calls() == _down("learner", machine.clone)


def test_uninstall_can_delete_the_clone_it_runs_from(machine: Machine):
    machine.add_clone()
    result = machine.run(machine.clone / "uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("learner", machine.clone)
    assert not machine.clone.exists()


def test_uninstall_goes_through_sudo_when_it_has_to(machine: Machine):
    machine.add_clone()
    machine.set("daemon", "root-only")
    result = machine.pipe("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert machine.compose_calls() == _down("root", machine.clone)


@pytest.mark.parametrize(
    "name, value, reason",
    [
        ("daemon",
         "stopped",
         "Docker cannot be reached"),
        ("down-status",
         "1",
         "could not remove the stack of compose.yml"),
    ]
)
def test_failed_uninstall_says_why_and_keeps_the_clone(
    machine: Machine,
    name: str,
    value: str,
    reason: str
):
    machine.add_clone()
    machine.set(name, value)
    result = machine.pipe("uninstall.sh")
    assert result.returncode != 0
    assert reason in result.stderr
    assert "rveng removed" not in result.stderr
    assert (machine.clone / "compose.yml").exists()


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
