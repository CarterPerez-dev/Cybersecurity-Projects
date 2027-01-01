"""
©AngelaMos | 2026
test_deployment.py

Tests for the compose files, the justfile, and the example settings

No container is started. The arena gets the fixed variables of a compose file,
and docker and uv are stand-ins that note how a recipe called them.

Tests:
  Session limits - visitors behind nginx count one by one and cannot forge an address
  Recipes - work in a fresh clone, keep settings that are there, take awkward file names
  Containers - no package comes from git, which they do not have, and logs have a limit
  Settings - each one is read by something, a required one is in the example

Connects to:
  compose.yml, dev.compose.yml, cloudflared.compose.yml, uv.lock - the containers
  justfile, .env.example, .env.development.example - the recipes and their settings
  app.py - build_arena(), loaded by its name as uvicorn does it
"""

import asyncio
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Final

import pytest
import uvicorn
from httpx2 import ASGITransport, AsyncClient
from ruamel.yaml import YAML

from not_sandboxed import config


PROJECT: Final = Path(__file__).parents[1]
NGINX_ADDRESS: Final = ("172.20.0.3", 40_000)
COMPOSE_FILES: Final = ("compose.yml", "dev.compose.yml")
EXAMPLES: Final = (".env.example", ".env.development.example")
REAL_PROGRAMS: Final = ("bash", "cp", "just", "touch")
COULD_NOT_START: Final = (126, 127)
STUB_DOCKER: Final = """#!/bin/sh
echo "$@" >> "$CALLS"
while [ $# -gt 0 ]; do
    if [ "$1" = "--env-file" ] && [ ! -f "$2" ]; then
        echo "couldn't find env file: $2" >&2
        exit 14
    fi
    shift
done
"""
STUB_UV: Final = """#!/bin/sh
printf '%s\\n' "$@" >> "$CALLS"
"""
AWKWARD_NAMES: Final = (
    "my tickets.jsonl",
    "a; touch owned",
    "$(touch owned)",
    "sam's.jsonl",
)


def _arena_service(compose: str) -> dict[str, Any]:
    """
    Read what a compose file says about the arena container
    """
    document = YAML(typ = "safe").load((PROJECT / compose).read_text())
    service: dict[str, Any] = document["services"]["arena"]
    return service


def _served_by(compose: str, monkeypatch: pytest.MonkeyPatch) -> Any:
    """
    Load the arena like uvicorn does, with the fixed variables of a compose file
    """
    for entry in _arena_service(compose)["environment"]:
        name, value = entry.split("=", 1)
        if "$" not in value:
            monkeypatch.setenv(name, value)

    server = uvicorn.Config("not_sandboxed.arena.app:build_arena", factory = True)
    server.load()
    return server.loaded_app


def _new_sessions(app: Any, forwarded: list[str]) -> list[int]:
    """
    Ask for a session per forwarded address, as nginx does, and return the statuses
    """
    async def ask() -> list[int]:
        """
        Send the requests one after another from the address of nginx
        """
        transport = ASGITransport(app = app, client = NGINX_ADDRESS)
        async with AsyncClient(transport = transport,
                               base_url = "http://arena") as nginx:
            return [
                (
                    await nginx.post(
                        "/api/session",
                        headers = {"X-Forwarded-For": addresses},
                    )
                ).status_code for addresses in forwarded
            ]

    return asyncio.run(ask())


@pytest.mark.parametrize("compose", COMPOSE_FILES)
def test_visitors_behind_nginx_are_metered_one_by_one(
    compose: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    visitors = [
        f"203.0.113.{index}"
        for index in range(1, config.ARENA_MAX_SESSIONS_PER_WINDOW + 4)
    ]

    statuses = _new_sessions(_served_by(compose, monkeypatch), visitors)

    assert statuses == [200] * len(visitors)


@pytest.mark.parametrize("compose", COMPOSE_FILES)
def test_a_visitor_cannot_escape_the_meter_by_forging_the_header(
    compose: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    forged = [
        f"198.51.100.{index}, 203.0.113.7"
        for index in range(config.ARENA_MAX_SESSIONS_PER_WINDOW + 1)
    ]

    statuses = _new_sessions(_served_by(compose, monkeypatch), forged)

    assert statuses[-1] == 429


def _fresh_clone(tmp_path: Path) -> dict[str, str]:
    """
    Make a clone and return an environment whose docker and uv are stand-ins
    """
    clone, tools = tmp_path / "clone", tmp_path / "bin"
    clone.mkdir()
    tools.mkdir()
    for name in ("justfile", *EXAMPLES):
        shutil.copy(PROJECT / name, clone)
    for name in REAL_PROGRAMS:
        (tools / name).symlink_to(shutil.which(name) or name)
    for name, script in (("docker", STUB_DOCKER), ("uv", STUB_UV)):
        (tools / name).write_text(script)
        (tools / name).chmod(0o755)
    return os.environ | {"PATH": str(tools), "CALLS": str(tmp_path / "calls")}


def _just(
    tmp_path: Path,
    environment: dict[str,
                      str],
    *recipe: str,
) -> subprocess.CompletedProcess[str]:
    """
    Run a recipe in the clone
    """
    return subprocess.run(
        ["just",
         *recipe],
        cwd = tmp_path / "clone",
        env = environment,
        capture_output = True,
        text = True,
        check = False,
    )


def _run_in_a_fresh_clone(tmp_path: Path, *recipe: str) -> list[str]:
    """
    Run a recipe in a new clone and return how it called docker or uv
    """
    finished = _just(tmp_path, _fresh_clone(tmp_path), *recipe)

    assert finished.returncode == 0, finished.stderr
    return (tmp_path / "calls").read_text().splitlines()


@pytest.mark.skipif(shutil.which("just") is None, reason = "just is not installed")
def test_a_recipe_is_never_handed_to_the_real_program(tmp_path: Path) -> None:
    environment = _fresh_clone(tmp_path)
    (tmp_path / "bin" / "uv").chmod(0o644)

    finished = _just(tmp_path, environment, "harvest")

    assert finished.returncode in COULD_NOT_START, finished.stderr


@pytest.mark.skipif(shutil.which("just") is None, reason = "just is not installed")
@pytest.mark.parametrize(
    "recipe",
    [
        "arena",
        "arena-down",
        "arena-logs",
        "arena-dev",
        "arena-dev-down",
        "tunnel",
        "tunnel-down",
        "audit-tail",
        "bypasses-export",
    ],
)
def test_a_container_recipe_works_in_a_fresh_clone(recipe: str, tmp_path: Path) -> None:
    [call] = _run_in_a_fresh_clone(tmp_path, recipe)

    assert call.startswith("compose ")


@pytest.mark.skipif(shutil.which("just") is None, reason = "just is not installed")
@pytest.mark.parametrize("name", AWKWARD_NAMES)
def test_an_export_goes_into_the_file_that_was_named(name: str, tmp_path: Path) -> None:
    _run_in_a_fresh_clone(tmp_path, "bypasses-export", name)

    found = {path.name for path in (tmp_path / "clone").iterdir()}
    assert name in found
    assert "owned" not in found


@pytest.mark.skipif(shutil.which("just") is None, reason = "just is not installed")
@pytest.mark.parametrize("name", AWKWARD_NAMES)
def test_a_harvest_is_handed_the_paths_that_were_named(
    name: str,
    tmp_path: Path,
) -> None:
    words = _run_in_a_fresh_clone(tmp_path, "harvest", name, f"corpus of {name}")

    assert words[-2 :] == [name, f"corpus of {name}"]
    assert not (tmp_path / "clone" / "owned").exists()


@pytest.mark.skipif(shutil.which("just") is None, reason = "just is not installed")
def test_a_recipe_keeps_the_settings_that_are_already_there(tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / ".env").write_text("NS_UI_PORT=41234\n")

    subprocess.run(
        [
            "just",
            "--justfile",
            str(PROJECT / "justfile"),
            "--working-directory",
            str(clone),
            "_env",
            ".env"
        ],
        check = True,
    )

    assert (clone / ".env").read_text() == "NS_UI_PORT=41234\n"


def test_nothing_the_project_installs_is_fetched_with_git() -> None:
    locked = tomllib.loads((PROJECT / "uv.lock").read_text())["package"]

    assert locked
    assert [package["name"] for package in locked if "git" in package["source"]] == [], (
        "the container that uv sync runs in has no git"
    )


@pytest.mark.parametrize("compose", ["compose.yml", "cloudflared.compose.yml"])
def test_no_container_that_visitors_reach_logs_without_a_limit(compose: str) -> None:
    services = YAML(typ = "safe").load((PROJECT / compose).read_text())["services"]

    unlimited = [
        name for name, service in services.items()
        if "max-size" not in service.get("logging", {}).get("options", {})
    ]

    assert unlimited == []


def _without_what_it_passes_on(compose: str) -> str:
    """
    A compose file without the variables it only hands to a container or
    a build, where something else has to read them
    """
    document = YAML(typ = "safe").load((PROJECT / compose).read_text())
    for service in document["services"].values():
        service.pop("environment", None)
        service.get("build", {}).pop("args", None)
    return str(document)


@pytest.mark.parametrize(
    ("example",
     "composes"),
    [
        (".env.example",
         ("compose.yml",
          "cloudflared.compose.yml")),
        (".env.development.example",
         ("dev.compose.yml",
          )),
    ],
)
def test_every_setting_is_read_by_something(
    example: str,
    composes: tuple[str,
                    ...],
) -> None:
    offered = re.findall(r"^(\w+)=", (PROJECT / example).read_text(), re.M)
    for compose in composes:
        offered += re.findall(r"\$\{(\w+)", (PROJECT / compose).read_text())
    code = [
        *PROJECT.glob("src/**/*.py"),
        *PROJECT.glob("frontend/src/**/*.ts*"),
        PROJECT / "frontend" / "index.html",
        PROJECT / "frontend" / "vite.config.ts",
    ]
    readers = " ".join(
        (
            *(path.read_text() for path in code),
            *map(_without_what_it_passes_on,
                 composes),
        )
    )

    assert offered
    assert {name for name in offered if name not in readers} == set()


def test_every_variable_the_operator_must_set_is_in_the_example() -> None:
    required = {
        name
        for compose in PROJECT.glob("*compose.yml")
        for name in re.findall(r"\$\{(\w+):\?", compose.read_text())
    }
    example = (PROJECT / ".env.example").read_text()

    assert required
    assert required <= set(re.findall(r"^(\w+)=", example, re.M))
