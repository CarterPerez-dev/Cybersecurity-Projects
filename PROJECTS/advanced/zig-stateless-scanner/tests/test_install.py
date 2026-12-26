"""
©AngelaMos | 2026
test_install.py
"""

import os
import shutil
import subprocess
import tempfile
import unittest

import netlab


PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUBDIR = "PROJECTS/advanced/zig-stateless-scanner"
INSTALLED = ".local/bin/zingela"
TOOLS = (
    "bash basename cat chmod cp dirname grep head id install mkdir mktemp rm sed "
    "sha256sum sort tar tr uname"
).split()
SETCAP = shutil.which("setcap", path = netlab.SBIN)

GIT = f"""
for destination; do :; done
[ "$1" = clone ] || exit 0
mkdir -p "$destination/.git" "$destination/{SUBDIR}"
"""

APT = """
echo "Hit:1 http://deb.debian.org/debian trixie InRelease"
echo "Reading package lists..."
[ "$1" = install ] || exit 0
cp "$HOME/git" "${0%/*}/git"
echo "Setting up git (1:2.47.3-0+deb13u1) ..."
"""

ZIG = """
if [ "$1" = version ]; then echo "${ZIG_VERSION:-0.17.1}"; exit 0; fi
mkdir -p zig-out/bin
printf '#!/bin/sh\\necho zingela 0.0.0\\n' > zig-out/bin/zingela
chmod +x zig-out/bin/zingela
"""

USABLE_ZIGS = ("0.17.1", "0.17.2", "0.17.10")
OTHER_ZIGS = (
    "0.16.0 0.17.0 0.17.2-dev.7+3f1a9c2b1 0.18.0-dev.1+3f1a9c2b1 0.18.0 0.170.1 1.17.1"
).split()

FAKE_SETCAP = """
if [ "$1" = -r ]; then rm "$HOME/capabilities"; else echo "$1" > "$HOME/capabilities"; fi
"""

ZIG_FOR_A_CONTAINER = ZIG.replace(
    "echo zingela",
    '[ ! -e "$HOME/capabilities" ] || exit 126\\necho zingela',
)

FILES_FOR = {
    ".bashrc .profile": {".bashrc",
                         ".profile"},
    ".bash_profile .profile": {".bashrc",
                               ".bash_profile"},
    ".bash_login .profile": {".bashrc",
                             ".bash_login"},
    ".profile": {".bashrc",
                 ".profile"},
    "": {".bashrc",
         ".profile"},
}


class Sandbox(unittest.TestCase):
    """
    A home directory on a machine with a compiler, but without a network
    """
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        self.bin = self.write("bin/.keep", "").removesuffix("/.keep")
        for tool in TOOLS:
            os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.stub("bin/curl", "exit 22")
        self.stub("bin/zig", ZIG)
        self.stub("bin/git", GIT)

    def write(self, name, text):
        """
        Write a file under the home directory and return its path
        """
        path = os.path.join(self.home, name)
        os.makedirs(os.path.dirname(path), exist_ok = True)
        with open(path, "w", encoding = "utf-8") as file:
            file.write(text)
        return path

    def read(self, name):
        """
        The lines of a file under the home directory
        """
        with open(os.path.join(self.home, name), encoding = "utf-8") as file:
            return file.read().splitlines()

    def stub(self, name, script):
        """
        Write an executable shell script under the home directory
        """
        path = self.write(name, f"#!{shutil.which('bash')}\n{script}")
        os.chmod(path, 0o755)

    def pipe(self, script, *args, home = "", cwd = "", **env):
        """
        Run a script of the project the way `curl ... | bash -s -- args` does
        """
        home = os.path.normpath(os.path.join(self.home, home))
        cwd = os.path.join(home, cwd)
        argv = [os.path.join(self.bin, "bash"), "-s", "--", *args]
        env |= {"HOME": home, "PATH": self.bin}
        with open(os.path.join(PROJECT, script), "rb") as source:
            return subprocess.run(
                argv,
                stdin = source,
                cwd = cwd,
                env = env,
                capture_output = True,
                text = True,
                check = False
            )

    def install(self, *args, home = "", binary = INSTALLED, **kwargs):
        """
        Run the installer and check that it leaves a working binary
        """
        ran = self.pipe("install.sh", *args, home = home, **kwargs)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        installed = os.path.join(self.home, home, binary)
        self.assertTrue(os.access(installed, os.X_OK), ran.stderr)
        return ran


class Building(Sandbox):
    """
    The installer builds zingela and nothing else, with a compiler that can
    """
    def test_on_a_machine_that_has_git(self):
        self.install()

    def test_on_a_machine_that_has_to_install_git_first(self):
        os.rename(os.path.join(self.bin, "git"), os.path.join(self.home, "git"))
        self.stub("bin/apt-get", APT)
        self.assertIn("Setting up git", self.install().stderr)

    def test_another_zig_project_is_left_alone(self):
        self.write("other/src/main.zig", "")
        self.write("other/build.zig", "")
        self.write("other/build.zig.zon", ".{\n    .name = .other,\n}\n")
        self.install(cwd = "other")
        self.assertNotIn("zig-out", os.listdir(os.path.join(self.home, "other")))

    def test_a_clone_is_built_where_it_is(self):
        with open(os.path.join(PROJECT, "build.zig.zon"), encoding = "utf-8") as file:
            self.write(f"clone/{SUBDIR}/build.zig.zon", file.read())
        for folder in ("clone", f"clone/{SUBDIR}"):
            with self.subTest(folder):
                self.install(cwd = folder)
                self.assertNotIn(".cache", os.listdir(self.home))

    def test_only_a_compiler_of_the_same_release_is_used(self):
        for version in USABLE_ZIGS:
            with self.subTest(version):
                self.install(ZIG_VERSION = version)
        for version in OTHER_ZIGS:
            with self.subTest(version):
                self.write(f"{version}/.keep", "")
                ran = self.pipe("install.sh", home = version, ZIG_VERSION = version)
                self.assertNotEqual(ran.returncode, 0)
                self.assertIn("ziglang.org/download/0.17.1/", ran.stderr)
                self.assertNotIn(".local", os.listdir(os.path.join(self.home, version)))


class Setup(Sandbox):
    """
    After the installer, zingela starts by its name and may send raw frames
    """
    @unittest.skipUnless(SETCAP, "setcap is not installed")
    def test_the_capabilities_are_granted_when_setcap_is_not_on_the_path(self):
        self.assertIn("granted CAP_NET_RAW", self.install().stderr)
        installed = os.path.join(self.home, INSTALLED)
        self.assertTrue(os.getxattr(installed, "security.capability"))

    def test_capabilities_that_keep_zingela_from_starting_are_taken_away(self):
        self.stub("bin/setcap", FAKE_SETCAP)
        self.stub("bin/zig", ZIG_FOR_A_CONTAINER)
        ran = self.install()
        self.assertIn("does not let programs have CAP_NET_RAW", ran.stderr)
        self.assertNotIn("granted CAP_NET_RAW", ran.stderr)
        self.assertNotIn("capabilities", os.listdir(self.home))

    def test_the_path_goes_into_a_file_of_the_terminal_and_one_of_the_login(self):
        for number, (existing, written) in enumerate(FILES_FOR.items()):
            with self.subTest(existing):
                home = f"home{number}"
                self.write(f"{home}/.keep", "")
                for name in existing.split():
                    self.write(f"{home}/{name}", "export SETTING=kept\n")
                before = set(os.listdir(os.path.join(self.home, home)))
                self.install(home = home)
                self.install(home = home)
                after = set(os.listdir(os.path.join(self.home, home)))
                created = after - before - {".cache", ".local"}
                self.assertEqual(created, written - before)
                line = f'export PATH="{self.home}/{home}/.local/bin:$PATH"'
                for name in {*existing.split(), *written}:
                    count = self.read(f"{home}/{name}").count(line)
                    self.assertEqual(count, int(name in written), name)

    def test_a_login_file_that_reads_bashrc_stays_as_it_is(self):
        reads_bashrc = "[ -f ~/.bashrc ] && . ~/.bashrc"
        self.write(".bash_profile", f"{reads_bashrc}\n")
        self.install()
        self.assertEqual(self.read(".bash_profile"), [reads_bashrc])
        self.assertIn(
            f'export PATH="{self.home}/.local/bin:$PATH"',
            self.read(".bashrc")
        )

    def test_a_login_shell_keeps_its_settings_and_finds_the_binary(self):
        self.write(".profile", "export SETTING=kept\n")
        self.install()
        login = ["bash", "-l", "-c", 'echo "$SETTING"; command -v zingela']
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        shown = subprocess.run(login, env = env, stdout = subprocess.PIPE, check = True)
        expected = f"kept\n{self.home}/{INSTALLED}\n"
        self.assertTrue(shown.stdout.decode().endswith(expected), shown.stdout)

    def test_a_relative_prefix_is_relative_to_where_the_installer_runs(self):
        for args in (["--prefix", "tools"], ["--prefix=tools"]):
            with self.subTest(args):
                self.install(*args, binary = "tools/zingela")
                line = f'export PATH="{self.home}/tools:$PATH"'
                self.assertIn(line, self.read(".profile"))
                ran = self.pipe("uninstall.sh", *args)
                self.assertEqual(ran.returncode, 0, ran.stderr)
                self.assertIn(line, ran.stderr)
                self.assertEqual(os.listdir(os.path.join(self.home, "tools")), [])

    def test_a_prefix_without_a_directory_is_refused(self):
        for script in ("install.sh", "uninstall.sh"):
            for arg in ("--prefix", "--prefix="):
                with self.subTest(script, arg = arg):
                    ran = self.pipe(script, arg)
                    self.assertEqual(ran.returncode, 1)
                    self.assertIn("--prefix needs a directory", ran.stderr)
