"""
©AngelaMos | 2026
test_recipes.py

Tests for the recipes of the justfile, with stand-ins for zig and sudo

Each test works on a copy of the justfile in a temporary project. The stand-in for
zig writes a program that prints how it was built, and so the tests know which
binary a recipe has started. Without just on the machine all of them are skipped.

Tests:
  Binary - setcap, run, scan and smoke take the last build, or make the first one
  Arguments - they arrive as they were typed, spaces and quotes included
  Version - tags of other projects in the repository do not count

Connects to:
  justfile - the recipes under test
"""

import os
import shutil
import subprocess
import tempfile
import unittest

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JUST = shutil.which("just")
GRANT = "setcap cap_net_raw,cap_net_admin=eip"

ZIG = """
printf '%s\\n' "$@" > zig.args
[ "$1 $2" = "build e2e" ] && exit 0
mkdir -p zig-out/bin
printf '#!/bin/sh\\necho "built with %s"\\nprintf "%%s\\\\n" "$@"\\n' "$*" > zig-out/bin/zingela
chmod +x zig-out/bin/zingela
"""

BUILDS = {
    "build": "build",
    "safe": "build -Doptimize=safe",
    "fast": "build -Doptimize=fast",
    "xdp": "build -Doptimize=safe -Dxdp=true",
}

GIT_HISTORY = """
git init -q
git config user.name tester
git config user.email tester@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false
git commit -q --allow-empty -m one
git tag v1.2.3
git commit -q --allow-empty -m two
git tag other-v9.9.9
"""


@unittest.skipUnless(JUST, "just is not installed")
class Recipes(unittest.TestCase):
    """
    The justfile, with stand-ins for zig and sudo
    """
    def setUp(self):
        """
        Put a copy of the justfile and the stand-ins into a temporary folder
        """
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.project = os.path.join(folder.name, "the project")
        os.mkdir(self.project)
        shutil.copy(os.path.join(PROJECT, "justfile"), self.project)
        self.env = {"PATH": f"{folder.name}:/usr/bin:/bin", "HOME": folder.name}
        for name, script in (("zig", ZIG), ("sudo", 'echo "$*" > sudo.args\n')):
            path = os.path.join(folder.name, name)
            with open(path, "w", encoding = "ascii") as file:
                file.write(f"#!/bin/sh\n{script}")
            os.chmod(path, 0o755)

    def run_in_project(self, *argv):
        """
        Run a program in the project folder and return the lines it printed
        """
        done = subprocess.run(
            argv,
            cwd = self.project,
            env = self.env,
            stdin = subprocess.DEVNULL,
            capture_output = True,
            text = True,
            check = False
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def just(self, *args):
        """
        Run a recipe and return the lines it printed
        """
        return self.run_in_project(JUST, *args)

    def read(self, name):
        """
        The lines of a file that a stand-in wrote
        """
        with open(os.path.join(self.project, name), encoding = "ascii") as file:
            return file.read().splitlines()

    def test_the_binary_that_was_built_is_the_one_that_is_used(self):
        binary = os.path.join(self.project, "zig-out/bin/zingela")
        for recipe, build in BUILDS.items():
            with self.subTest(recipe):
                self.just(recipe)
                self.just("setcap")
                self.assertEqual(self.read("sudo.args"), [f"{GRANT} {binary}"])
                used = f"built with {build}"
                self.assertEqual(self.just("run", "--version"), [used, "--version"])
                self.assertEqual(self.just("scan", "--udp"), [used, "scan", "--udp"])
                self.assertEqual(self.just("smoke"), [used, "smoke"])

    def test_a_missing_binary_is_built_first(self):
        for recipe in ("setcap", "run", "scan", "smoke"):
            with self.subTest(recipe):
                self.just(recipe)
                self.assertEqual(self.read("zig.args"), BUILDS["safe"].split())
                shutil.rmtree(os.path.join(self.project, "zig-out"))

    def test_arguments_arrive_as_they_were_typed(self):
        typed = ["--target", "two words", "$HOME", "a;touch broken", '"', "*"]
        self.assertEqual(self.just("run", *typed)[1 :], typed)
        self.assertEqual(self.just("scan", *typed)[1 :], ["scan", *typed])
        self.just("e2e", *typed)
        self.assertEqual(self.read("zig.args"), ["build", "e2e", "--", *typed])
        self.assertNotIn("broken", os.listdir(self.project))

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_the_version_ignores_the_tags_of_other_projects(self):
        self.run_in_project("sh", "-e", "-c", GIT_HISTORY)
        version = self.just("--evaluate", "version")[0]
        self.assertRegex(version, r"^v1\.2\.3-1-g[0-9a-f]+$")
