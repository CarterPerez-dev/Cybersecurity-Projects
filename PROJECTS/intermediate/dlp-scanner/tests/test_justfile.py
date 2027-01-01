"""
©AngelaMos | 2026
test_justfile.py

Tests for the recipes in the justfile

A stand-in for uv prints the arguments that just passes to it. That shows
if a file name with spaces and a quote still arrives in one piece. The
arguments of the test recipe are also given to pytest, which has to collect
tests with them. Without just, both tests are skipped.

Tests:
  just run - arguments reach dlp-scan as they were typed
  just test - the folder that it names has tests

Connects to:
  justfile - the recipes
"""

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).parents[1]
COULD_NOT_START = (126, 127)


@pytest.fixture
def handed_to_uv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[...,
              list[str]]:
    """
    Run a recipe with a stand-in for uv and return the arguments it received
    """
    just = shutil.which("just")
    if just is None:
        pytest.skip("the recipes need just")

    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\0" "$@"\n')
    uv.chmod(0o755)
    (tmp_path / "sh").symlink_to(shutil.which("sh") or "sh")
    monkeypatch.setenv("PATH", str(tmp_path))

    def run(*arguments: str) -> list[str]:
        """
        Run just with these arguments and read what uv was given
        """
        done = subprocess.run(
            [just,
             *arguments],
            cwd = PROJECT_ROOT,
            capture_output = True,
            text = True,
            check = True,
        )
        return done.stdout.split("\0")[:-1]

    return run


def test_a_recipe_is_never_handed_to_the_real_uv(
    handed_to_uv: Callable[...,
                           list[str]],
    tmp_path: Path,
) -> None:
    (tmp_path / "uv").chmod(0o644)
    with pytest.raises(subprocess.CalledProcessError) as failed:
        handed_to_uv("run", "--version")
    assert failed.value.returncode in COULD_NOT_START


def test_arguments_reach_the_scanner_as_they_were_typed(
    handed_to_uv: Callable[...,
                           list[str]],
) -> None:
    typed = ["file", "it's my report.txt", "$HOME; echo hello", "*", ""]
    assert handed_to_uv("run", *typed) == ["run", "dlp-scan", *typed]


def test_the_test_recipe_selects_tests(
    handed_to_uv: Callable[...,
                           list[str]],
) -> None:
    command = handed_to_uv("test")
    assert command[: 2] == ["run", "pytest"]
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            *command[1 :],
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider"
        ],
        cwd = PROJECT_ROOT,
        capture_output = True,
        text = True,
        check = False,
    )
    assert done.returncode == 0, done.stdout[-500 :]
