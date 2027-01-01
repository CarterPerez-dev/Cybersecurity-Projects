"""
©AngelaMos | 2026
test_packaging.py

Tests for the package and for its Docker image, without Docker

The steps of the image are read out of api.dockerfile. uv plans every uv sync in
it without installing anything, and the health check runs here against a
stand-in server, with a proxy set that does not answer. If uv is not on the
PATH, the install steps are not tested.

Tests:
  Package - requires what the engine imports, which is capstone and no more
  api.dockerfile - installs uvicorn, and its health check asks no proxy
  create_app() - asks for a store if there is no challenges folder

Connects to:
  api.dockerfile - the steps under test
  app.py, store.py - create_app(), CHALLENGES_ROOT, and InMemoryProgress
  conftest.py - app_port, the stand-in server
"""

import json
import os
import re
import shutil
import subprocess
import sys
from importlib.metadata import requires
from pathlib import Path

import pytest
from rveng.api import app as appmod
from rveng.api.store import InMemoryProgress


ROOT = Path(__file__).resolve().parents[1]
API_IMAGE = ROOT / "infra" / "docker" / "api.dockerfile"
INSTALL_STEP = re.compile(r"^RUN (uv sync .+)$", re.MULTILINE)
HEALTH_CHECK = re.compile(r"^HEALTHCHECK .+ CMD (\[.+\])$", re.MULTILINE)
API_PORT = "8000"
CLOSED_PORT = 9
DEAD_PROXY = f"http://127.0.0.1:{CLOSED_PORT}"

NAME = re.compile(r"[\w-]+")
IMPORT_THE_ENGINE = """
import importlib, pkgutil, sys
from importlib.metadata import packages_distributions
before = set(sys.modules)
import rveng.engine
for module in pkgutil.iter_modules(rveng.engine.__path__):
    importlib.import_module(f"rveng.engine.{module.name}")
loaded = {name.partition(".")[0] for name in set(sys.modules) - before}
installed = packages_distributions()
print(*{package for name in loaded for package in installed.get(name, [])})
"""


def test_package_requires_exactly_what_the_engine_imports():
    engine = subprocess.run(
        [sys.executable,
         "-c",
         IMPORT_THE_ENGINE],
        capture_output = True,
        text = True,
        check = True
    )
    imported = set(engine.stdout.split()) - {"rveng"}
    always = [r for r in requires("rveng") or [] if "extra ==" not in r]
    assert imported == {"capstone"}
    assert {NAME.findall(requirement)[0] for requirement in always} == imported


@pytest.mark.skipif(shutil.which("uv") is None, reason = "needs uv on PATH")
def test_image_installs_the_server_it_starts(tmp_path: Path):
    steps = INSTALL_STEP.findall(API_IMAGE.read_text())
    assert steps
    for step in steps:
        plan = subprocess.run(
            [*step.split(),
             "--dry-run",
             "--color",
             "never"],
            cwd = ROOT,
            env = {
                **os.environ,
                "UV_PROJECT_ENVIRONMENT": str(tmp_path / "venv")
            },
            capture_output = True,
            text = True,
            check = True
        )
        assert "+ uvicorn==" in plan.stderr, step


def _health_check_behind_a_proxy(port: int) -> int:
    """
    Run the health check of the image on a port, while a dead proxy is set
    """
    dockerfile = API_IMAGE.read_text().replace("\\\n", "")
    code = json.loads(HEALTH_CHECK.findall(dockerfile)[0])[-1]
    probe = subprocess.run(
        [sys.executable,
         "-c",
         code.replace(API_PORT,
                      str(port))],
        env = {"http_proxy": DEAD_PROXY},
        check = False
    )
    return probe.returncode


def test_image_health_check_asks_the_api_and_not_a_proxy(app_port: int):
    assert _health_check_behind_a_proxy(app_port) == 0
    assert _health_check_behind_a_proxy(CLOSED_PORT) != 0


def test_app_without_a_challenges_folder_asks_for_a_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(appmod, "CHALLENGES_ROOT", tmp_path / "challenges")
    with pytest.raises(FileNotFoundError, match = r"pass create_app\(\) a store"):
        appmod.create_app(progress = InMemoryProgress())
