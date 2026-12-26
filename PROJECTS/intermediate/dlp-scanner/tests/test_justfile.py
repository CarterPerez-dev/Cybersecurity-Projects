"""
©AngelaMos | 2026
test_justfile.py
"""

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).parents[1]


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
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")

    def run(*arguments: str) -> list[str]:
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
