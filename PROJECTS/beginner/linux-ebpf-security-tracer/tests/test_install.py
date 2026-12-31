"""
©AngelaMos | 2026
test_install.py

Tests for install.sh on a machine whose system commands are stand-ins

Every test copies the installer into an empty folder and gives it a PATH with
plain tools and small scripts in place of sudo, uv, curl and the package
managers. They only write down what they are asked for, so nothing is installed
and nobody becomes root.

Tests:
  TestBindings - The environment imports the bcc of the distribution
  TestUv - uv is found, brought or replaced
  TestOptions - Help only prints, and an unknown option is an error
  TestSystemPackages - The package names of every family of distributions
  TestTracingFilesystem - The mount table decides whether tracing is there

Connects to:
  install.sh - the installer under test
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


INSTALLER = Path(__file__).parent.parent / "install.sh"
KERNEL = "5.15.153.1-microsoft-standard-WSL2"
RUN_COMMAND = "sudo .venv/bin/ebpf-tracer"

APT_BINDINGS = "apt-get install -y -qq python3-bpfcc"
DNF_BINDINGS = "dnf install -y python3-bcc"
PACMAN_BINDINGS = "pacman -S --needed --noconfirm python-bcc"
ZYPPER_BINDINGS = "zypper --non-interactive install python3-bcc"
APK_BINDINGS = "apk add py3-bcc"

BINDINGS_BY_OS_RELEASE = {
    "ID=debian": APT_BINDINGS,
    "ID=ubuntu\nID_LIKE=debian": APT_BINDINGS,
    'ID=linuxmint\nID_LIKE="ubuntu debian"': APT_BINDINGS,
    "ID=fedora": DNF_BINDINGS,
    'ID="rhel"\nID_LIKE="fedora"': DNF_BINDINGS,
    'ID="almalinux"\nID_LIKE="rhel centos fedora"': DNF_BINDINGS,
    "ID=arch": PACMAN_BINDINGS,
    "ID=endeavouros\nID_LIKE=arch": PACMAN_BINDINGS,
    'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"': ZYPPER_BINDINGS,
    'ID="sles"\nID_LIKE="suse"': ZYPPER_BINDINGS,
    "ID=alpine": APK_BINDINGS,
}

HEADERS_BY_KERNEL = {
    ("ID=debian",
     "6.12.48-amd64"): "linux-headers-6.12.48-amd64",
    ("ID=fedora",
     "6.17.1-300.fc45.x86_64"): "kernel-devel-6.17.1-300.fc45.x86_64",
    ("ID=arch",
     "6.17.1-arch1-1"): "linux-headers",
    ("ID=sles\nID_LIKE=suse",
     "6.17.1-1-default"): "kernel-default-devel",
    ("ID=alpine",
     "6.18.2-0-lts"): "linux-lts-dev",
    ("ID=alpine",
     "6.18.2-0-virt"): "linux-virt-dev",
}

TRACING_BY_MOUNT = {
    "tracefs /sys/kernel/tracing tracefs rw,nosuid 0 0": "OK",
    "debugfs /sys/kernel/debug debugfs rw,nosuid 0 0": "OK",
    "tmpfs /srv/tracefs tmpfs rw,nosuid 0 0": "not mounted",
}

PLAIN_TOOLS = (
    "bash",
    "cat",
    "cp",
    "cut",
    "dirname",
    "grep",
    "gzip",
    "ln",
    "mkdir",
    "sed",
    "sh",
    "tar",
    "tr",
)
PACKAGE_MANAGERS = ("apt-get", "dnf", "pacman", "zypper", "apk")
PACKAGE_MANAGER = """#!/bin/sh
call="${0##*/} $*"
echo "$call" >> commands.log
case "$call" in
    *"$MISSING_PACKAGE"*) echo "Unable to locate package" >&2; exit 100 ;;
esac
"""
SHIM_WITHOUT_A_VERSION = "#!/bin/sh\necho 'No version is set for uv' >&2\nexit 126\n"
SUDO = """#!/bin/sh
exec "$@"
"""
ORDINARY_USER = "#!/bin/sh\necho 1000\n"
ROOT = "#!/bin/sh\necho 0\n"
UV = f"""#!/bin/sh
case "$*" in
    "sync --no-dev") exec {sys.executable} -m venv --without-pip .venv ;;
    sync*) echo "Git executable not found" >&2; exit 1 ;;
esac
"""
UV_ON_OFFER = "uv-on-offer"
UV_DOWNLOAD = f"""#!/bin/sh
cat <<'SCRIPT'
programs="${{UV_INSTALL_DIR:-${{XDG_BIN_HOME:-$HOME/.local/bin}}}}"
mkdir -p "$programs"
cp "$HOME/{UV_ON_OFFER}" "$programs/uv"
SCRIPT
echo "$UV_SCRIPT_ENDS"
"""
FAILED_DOWNLOAD = "#!/bin/sh\nexit 22\n"
UNAME = f"""#!/bin/sh
echo {KERNEL}
"""
SYSTEM_PYTHON = f"""#!/bin/sh
PYTHONPATH=system-packages exec {sys.executable} -S "$@"
"""


class Machine:
    """
    A project directory on a machine with stand-in system commands
    """
    def __init__(self, root: Path) -> None:
        """
        Copy the installer and fill the PATH with plain tools and stand-ins
        """
        self.root = root
        self.commands = root / "bin"
        self.commands.mkdir()
        for tool in PLAIN_TOOLS:
            (self.commands / tool).symlink_to(shutil.which(tool) or tool)
        self.bindings = root / "system-packages" / "bcc"
        self.bindings.parent.mkdir()
        shutil.copy(INSTALLER, root)
        for name, script in {
                **dict.fromkeys(PACKAGE_MANAGERS, PACKAGE_MANAGER),
                "sudo": SUDO,
                "id": ORDINARY_USER,
                "uv": UV,
                "uname": UNAME,
                "system-python": SYSTEM_PYTHON,
                "python3": SYSTEM_PYTHON,
        }.items():
            command = self.commands / name
            command.write_text(script)
            command.chmod(0o755)

    def provide_bcc(self) -> None:
        """
        Give the system Python the bindings in a directory users cannot write
        """
        self.bindings.mkdir()
        (self.bindings / "__init__.py").touch()
        self.bindings.chmod(0o555)

    def offer_uv_for_download(self, download: str = UV_DOWNLOAD) -> None:
        """
        Take uv off the machine and let curl answer for its install script
        """
        (self.commands / "uv").rename(self.root / UV_ON_OFFER)
        curl = self.commands / "curl"
        curl.write_text(download)
        curl.chmod(0o755)

    def install(
        self,
        os_release: str = "ID=debian",
        missing_package: str = "nothing-is-missing",
        mount: str = "proc /proc proc rw 0 0",
        options: tuple[str,
                       ...] = (),
        xdg_bin_home: str = "",
        uv_script_ends: str = "",
        has_home: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        """
        Run the installer the way a user does
        """
        (self.root / "os-release").write_text(os_release)
        (self.root / "mounts").write_text(f"{mount}\n")
        env = {
            "PATH": str(self.commands),
            "HOME": str(self.root),
            "OS_RELEASE": "os-release",
            "MOUNTS": "mounts",
            "MODULES": "modules",
            "SYSTEM_PYTHON": str(self.commands / "system-python"),
            "MISSING_PACKAGE": missing_package,
            "XDG_BIN_HOME": xdg_bin_home,
            "UV_SCRIPT_ENDS": uv_script_ends,
        }
        if not has_home:
            del env["HOME"]
        return subprocess.run(
            ["./install.sh",
             *options],
            cwd = self.root,
            env = env,
            capture_output = True,
            text = True,
            start_new_session = True,
        )

    def requested(self) -> list[str]:
        """
        List the package manager calls the installer made
        """
        log = self.root / "commands.log"
        return log.read_text().splitlines() if log.exists() else []

    def environment_imports_bcc(self) -> bool:
        """
        Try the import the tracer starts with
        """
        python = self.root / ".venv" / "bin" / "python"
        return subprocess.run([python, "-c", "import bcc"]).returncode == 0


@pytest.fixture()
def machine(tmp_path):
    """
    Provide a machine whose system Python has no bindings yet
    """
    machine = Machine(tmp_path)
    yield machine
    if machine.bindings.exists():
        machine.bindings.chmod(0o755)


class TestBindings:
    """
    Tests for making BCC usable from the project environment
    """
    def test_environment_can_import_bcc(self, machine):
        """
        Succeeds with an environment the tracer can start from
        """
        machine.provide_bcc()

        result = machine.install()

        assert result.returncode == 0, result.stdout + result.stderr
        assert machine.environment_imports_bcc()
        assert RUN_COMMAND in result.stdout

    def test_git_is_not_needed(self, machine):
        """
        Leaves out the development tools, which uv would fetch with git
        """
        machine.provide_bcc()

        assert "Git executable not found" not in machine.install().stderr

    def test_second_run_keeps_the_environment_working(self, machine):
        """
        Can be repeated without breaking the first installation
        """
        machine.provide_bcc()
        machine.install()

        assert machine.install().returncode == 0
        assert machine.environment_imports_bcc()

    def test_bindings_of_another_python_are_found(self, machine):
        """
        Falls back to the python3 on the PATH if the system one has no BCC
        """
        machine.provide_bcc()
        (machine.commands / "system-python").write_text("#!/bin/sh\nexit 1\n")

        assert machine.install().returncode == 0
        assert machine.environment_imports_bcc()

    def test_unusable_bcc_is_an_error(self, machine):
        """
        Does not claim success when the tracer could not start
        """
        result = machine.install()

        assert result.returncode == 1
        assert "BCC is not usable. See why with:" in result.stdout
        assert "Installation complete" not in result.stdout


class TestUv:
    """
    Tests for a machine that has no uv yet
    """
    def test_uv_is_found_where_programs_go_elsewhere(self, machine):
        """
        Uses the uv it fetched on a machine whose XDG_BIN_HOME is not ~/.local/bin
        """
        machine.provide_bcc()
        machine.offer_uv_for_download()

        result = machine.install(xdg_bin_home = str(machine.root / "programs"))

        assert result.returncode == 0, result.stdout + result.stderr
        assert machine.environment_imports_bcc()

    def test_uv_that_arrived_is_used_despite_a_failing_script(self, machine):
        """
        Goes on when the install script of uv fails after uv is in place
        """
        machine.provide_bcc()
        machine.offer_uv_for_download()

        result = machine.install(uv_script_ends = "exit 1")

        assert result.returncode == 0, result.stdout + result.stderr
        assert "reported a problem" in result.stdout
        assert machine.environment_imports_bcc()

    def test_uv_that_did_not_arrive_is_an_error(self, machine):
        """
        Names the missing uv instead of failing at the first call of it
        """
        machine.provide_bcc()
        machine.offer_uv_for_download(FAILED_DOWNLOAD)

        result = machine.install()

        assert result.returncode == 1
        assert "uv could not be installed" in result.stdout
        assert "Installation complete" not in result.stdout

    def test_what_the_download_takes_is_installed_first(self, machine):
        """
        Asks the package manager for the tools a small system lacks
        """
        machine.provide_bcc()
        machine.offer_uv_for_download()
        for tool in ("tar", "gzip"):
            (machine.commands / tool).unlink()

        result = machine.install()

        assert result.returncode == 0, result.stdout + result.stderr
        assert "apt-get install -y -qq tar gzip" in machine.requested()

    def test_nothing_is_installed_for_a_uv_that_is_there(self, machine):
        """
        Leaves out the tools that only a download takes
        """
        machine.provide_bcc()
        (machine.commands / "tar").unlink()

        assert machine.install().returncode == 0
        assert not any("tar" in call for call in machine.requested())

    def test_uv_that_does_not_run_is_replaced(self, machine):
        """
        Does not stop at the stand-in of a version manager without a version
        """
        machine.provide_bcc()
        machine.offer_uv_for_download()
        shim = machine.commands / "uv"
        shim.write_text(SHIM_WITHOUT_A_VERSION)
        shim.chmod(0o755)

        result = machine.install()

        assert result.returncode == 0, result.stdout + result.stderr
        assert machine.environment_imports_bcc()


class TestOptions:
    """
    Tests for calls that must not install anything
    """
    @pytest.mark.parametrize("option", ["-h", "--help"])
    def test_help_only_prints(self, machine, option):
        """
        Explains the installer without running it
        """
        result = machine.install(options = (option,
                                            ))

        assert result.returncode == 0
        assert "./install.sh [options]" in result.stdout
        assert machine.requested() == []

    def test_home_is_found_where_nothing_names_it(self, machine):
        """
        Starts in a systemd unit, which sets no HOME
        """
        result = machine.install(
            options = ("--help",
                       ),
            has_home = False
        )

        assert result.returncode == 0, result.stderr

    def test_unknown_option_is_an_error(self, machine):
        """
        Does not take a typo for permission to install
        """
        result = machine.install(options = ("--hlep",
                                            ))

        assert result.returncode == 1
        assert "unknown option: --hlep" in result.stdout
        assert machine.requested() == []


class TestSystemPackages:
    """
    Tests for installing packages through the package manager
    """
    @pytest.mark.parametrize(
        ("os_release",
         "command"),
        BINDINGS_BY_OS_RELEASE.items(),
    )
    def test_bindings_are_requested_alone(self, machine, os_release, command):
        """
        Keeps one missing package from blocking the bindings
        """
        machine.provide_bcc()

        machine.install(os_release)

        assert command in machine.requested()

    @pytest.mark.parametrize(
        ("system",
         "package"),
        HEADERS_BY_KERNEL.items(),
    )
    def test_headers_belong_to_the_running_kernel(self, machine, system, package):
        """
        Finds the package in the name that the kernel gives itself
        """
        os_release, kernel = system
        machine.provide_bcc()
        (machine.commands / "uname").write_text(f"#!/bin/sh\necho {kernel}\n")

        machine.install(os_release)

        assert machine.requested()[-1].split()[-1] == package

    def test_root_needs_no_sudo(self, machine):
        """
        Works in a container that has no sudo
        """
        machine.provide_bcc()
        (machine.commands / "id").write_text(ROOT)
        (machine.commands / "sudo").write_text("#!/bin/sh\nexit 1\n")

        result = machine.install()

        assert result.returncode == 0, result.stdout + result.stderr
        assert APT_BINDINGS in machine.requested()

    def test_outdated_package_lists_are_explained(self, machine):
        """
        Leaves the update of the whole system to the user of an Arch machine
        """
        result = machine.install("ID=arch", missing_package = "python-bcc")

        assert result.returncode == 1
        assert "pacman -Syu" in result.stdout

    def test_failed_update_is_a_warning(self, machine):
        """
        Is not stopped by a broken package source of another program
        """
        machine.provide_bcc()

        result = machine.install(missing_package = "apt-get update")

        assert result.returncode == 0, result.stdout + result.stderr
        assert "Not all package lists could be updated" in result.stdout
        assert APT_BINDINGS in machine.requested()

    def test_missing_headers_are_a_warning(self, machine):
        """
        Continues on kernels without a headers package and says so
        """
        machine.provide_bcc()

        result = machine.install(missing_package = f"linux-headers-{KERNEL}")

        assert result.returncode == 0
        assert "Unable to locate package" in result.stderr
        assert f"headers for kernel {KERNEL}" in result.stdout

    def test_problem_with_another_package_does_not_stop_it(self, machine):
        """
        Goes on when all packages are in place although the call failed
        """
        machine.provide_bcc()
        (machine.root / "modules" / KERNEL / "build").mkdir(parents = True)

        result = machine.install(missing_package = "apt-get install")

        assert result.returncode == 0, result.stdout + result.stderr
        assert "reported a problem, but BCC is in place" in result.stdout
        assert "Could not install the headers" not in result.stdout
        assert machine.environment_imports_bcc()

    def test_missing_bindings_package_is_an_error(self, machine):
        """
        Stops with the package manager's own message
        """
        result = machine.install(missing_package = "python3-bpfcc")

        assert result.returncode != 0
        assert "Unable to locate package" in result.stderr

    def test_unknown_distribution_can_bring_its_own_bindings(self, machine):
        """
        Works where the bindings were installed by hand
        """
        machine.provide_bcc()

        result = machine.install("ID=nixos")

        assert result.returncode == 0
        assert machine.environment_imports_bcc()


class TestTracingFilesystem:
    """
    Tests for finding the filesystem BCC reads tracepoints from
    """
    @pytest.mark.parametrize(("mount", "state"), TRACING_BY_MOUNT.items())
    def test_mount_table_decides(self, machine, mount, state):
        """
        Needs no access to the directory, which only root may enter
        """
        machine.provide_bcc()

        result = machine.install(mount = mount)

        assert re.search(f"Tracing filesystem:? {state}", result.stdout)
