"""
©AngelaMos | 2026
test_justfile.py

Tests the test-all recipe of the justfile, with stand-ins for sudo and uv

The recipe runs in a temporary project whose environment has no pytest, which is
how install.sh leaves it. The uv of the test makes pytest available there when
it is asked to sync. Without just, the tests are skipped.

Tests:
  test-all installs the development tools that are missing
  test-all writes no .pytest_cache, which would belong to root

Connects to:
  justfile - copied into the temporary project
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


JUSTFILE = Path(__file__).parent.parent / "justfile"
JUST = shutil.which("just")

SUDO = """#!/bin/sh
exec "$@"
"""
UV = """#!/bin/sh
case "$*" in
    sync) cp development-tools.pth .venv/lib/python*/site-packages ;;
    *) exit 1 ;;
esac
"""

pytestmark = pytest.mark.skipif(JUST is None, reason = "the recipes need just")


@pytest.fixture()
def installed_project(tmp_path):
    """
    Provide a project whose environment has no development tools yet
    """
    shutil.copy(JUSTFILE, tmp_path)
    tools = Path(pytest.__file__).parent.parent
    (tmp_path / "development-tools.pth").write_text(f"{tools}\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_sample.py").write_text("def test_sample(): pass\n")
    (tmp_path / "bin").mkdir()
    for name, script in {"sudo": SUDO, "uv": UV}.items():
        command = tmp_path / "bin" / name
        command.write_text(script)
        command.chmod(0o755)
    subprocess.run(
        [sys.executable,
         "-m",
         "venv",
         "--without-pip",
         tmp_path / ".venv"],
        check = True,
    )
    return tmp_path


def _run_recipe(name, project):
    """
    Run a recipe the way a user does after the installer has finished
    """
    return subprocess.run(
        [JUST,
         name],
        cwd = project,
        env = {
            "PATH": f"{project / 'bin'}:{os.defpath}",
            "HOME": str(project),
        },
        capture_output = True,
        text = True,
    )


class TestTestAll:
    """
    Tests for the recipe that runs every test as root
    """
    def test_missing_development_tools_are_installed(self, installed_project):
        """
        Works in the environment the installer leaves behind
        """
        result = _run_recipe("test-all", installed_project)

        assert result.returncode == 0, result.stdout + result.stderr
        assert "1 passed" in result.stdout

    def test_root_leaves_no_test_cache_behind(self, installed_project):
        """
        Writes no cache that later test runs without root could not update
        """
        result = _run_recipe("test-all", installed_project)

        assert result.returncode == 0, result.stdout + result.stderr
        assert not (installed_project / ".pytest_cache").exists()
