"""
ⒸAngelaMos | 2026
test_justfile.py

Tests that the recipes pass on what was typed

A file can have any name. The recipes run for real, with a program in the place
of uv that repeats the arguments it receives.

Tests:
  TestArguments - no space, quote, or semicolon in an argument means anything to the shell

Connects to:
  justfile - the recipes under test
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


PROJECT_DIR = Path(__file__).parent.parent
REPEAT_ARGUMENTS = '#!/bin/sh\nprintf "%s\\0" "$@"\n'
TYPED = ["my capture.pcap", "$(echo executed); echo executed", "it's", "*", "", "-c"]

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("just") is None,
    reason = "the recipes need just and a shell",
)


@pytest.fixture
def handed_to_uv(tmp_path, monkeypatch):
    """
    Run a recipe and return the arguments that uv would have received
    """
    uv = tmp_path / "uv"
    uv.write_text(REPEAT_ARGUMENTS)
    uv.chmod(0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([str(tmp_path), os.environ["PATH"]]))
    just = shutil.which("just")

    def run(*arguments):
        """
        Run just, and read the arguments from what the stand-in for uv printed
        """
        result = subprocess.run(
            [just,
             *arguments],
            cwd = PROJECT_DIR,
            capture_output = True,
            text = True,
            check = True,
        )
        return result.stdout.split("\0")[:-1]

    return run


class TestArguments:
    """
    Tests for the recipes that take arguments
    """
    @pytest.mark.parametrize(
        ("recipe",
         "command"),
        [
            ("run",
             ["netanal"]),
            ("capture",
             ["netanal",
              "capture"]),
            ("analyze",
             ["netanal",
              "analyze"]),
            ("stats",
             ["netanal",
              "stats"]),
            ("export",
             ["netanal",
              "export"]),
            ("chart",
             ["netanal",
              "chart"]),
            ("ruff",
             ["ruff",
              "check",
              "."]),
            ("mypy",
             ["mypy",
              "src/netanal/"]),
            ("test",
             ["pytest"]),
        ],
        ids = lambda value: value if isinstance(value, str) else "",
    )
    def test_arrive_as_they_were_typed(self, handed_to_uv, recipe, command):
        """
        Verify a name is neither split nor executed on its way to the program
        """
        assert handed_to_uv(recipe, *TYPED) == ["run", *command, *TYPED]
