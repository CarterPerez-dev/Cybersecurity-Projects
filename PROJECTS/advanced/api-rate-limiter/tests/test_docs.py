"""
ⒸAngelaMos | 2026
test_docs.py

Tests that run what the README, the examples and learn/ promise

Tests:
  README.md - the quick start starts and enforces its limit
  examples/USAGE.md - every Python example runs, and a rejected
    request gets the documented body
  examples/app.py - loaded the way uvicorn would serve it, the login
    works, stays limited and keeps passwords out of the URL, the user
    endpoints share their limit, and the middleware limits the rest.
    It listens where the documents say, and does not start if a
    middleware has a mistake
  examples/docker-compose.yml - Redis is only reachable locally, and
    where the documents say it is
  learn/04-CHALLENGES.md - the GCRA example passes its own tests
  Settings - every variable in a document exists
  pyproject.toml - license, version, Python version and requirements
    match the rest of the package
  justfile - every tool comes with the development setup
"""
from __future__ import annotations

import json
import re
import runpy
import tomllib
from pathlib import Path
from typing import Any

import pytest
import time_machine
import uvicorn
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from uvicorn.lifespan.on import LifespanOn

import fastapi_420
from fastapi_420.config import (
    DefenseSettings,
    FingerprintSettings,
    RateLimiterSettings,
    StorageSettings,
)
from fastapi_420.dependencies import set_global_limiter
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import SlowDownMiddleware
from fastapi_420.storage import MemoryStorage

from tests.conftest import (
    TEST_IP_LOCALHOST,
    TEST_JWT_SECRET,
    TEST_PEER,
    get_responses,
    get_statuses,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

PROJECT = Path(__file__).parent.parent
EXAMPLE = "examples/app.py"
COMPOSE_FILE = "examples/docker-compose.yml"
FORM = {"content-type": "application/x-www-form-urlencoded"}
SETTINGS = [
    RateLimiterSettings,
    StorageSettings,
    FingerprintSettings,
    DefenseSettings,
]

PYTHON_BLOCK = re.compile(r"```python\n(.*?)```", re.DOTALL)
JSON_BLOCK = re.compile(r"```json\n(.*?)```", re.DOTALL)
VARIABLE = re.compile(r"\b(?:REDIS_URL|RATELIMIT_[A-Z0-9_]*[A-Z0-9])\b")


def read(path: str) -> str:
    """
    Read a file of the project
    """
    return (PROJECT / path).read_text()


def read_documents() -> dict[str, str]:
    """
    Read every document that tells people how to use the library
    """
    paths = [
        PROJECT / "README.md",
        PROJECT / "examples" / "USAGE.md",
        *sorted((PROJECT / "learn").glob("*.md")),
    ]
    return {str(path.relative_to(PROJECT)): path.read_text() for path in paths}


def read_python_blocks(document: str) -> list[str]:
    """
    List the Python code blocks of a Markdown file
    """
    return PYTHON_BLOCK.findall(read(document))


class TestReadme:
    """
    Tests for the README
    """
    @pytest.mark.asyncio
    async def test_quick_start_enforces_its_limit(self, tmp_path: Path) -> None:
        script = tmp_path / "quick_start.py"
        script.write_text(read_python_blocks("README.md")[0])
        app = runpy.run_path(str(script))["app"]

        statuses = await get_statuses(app, ["/docs"] * 80)

        assert statuses.count(200) == 69


class TestUsageGuide:
    """
    Tests for examples/USAGE.md
    """
    @pytest.fixture
    def app(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> FastAPI:
        """
        Run every Python example, in the order of the document
        """
        monkeypatch.setenv("JWT_SECRET", TEST_JWT_SECRET)
        script = tmp_path / "usage.py"
        script.write_text("\n".join(read_python_blocks("examples/USAGE.md")))
        module = runpy.run_path(str(script))
        set_global_limiter(module["limiter"])
        return module["app"]

    @pytest.mark.asyncio
    async def test_examples_run_and_enforce_their_limits(self, app: FastAPI) -> None:
        logins = await get_statuses(
            app,
            ["/auth/login"] * 20,
            method = "POST",
            content = "username=test&password=test",
            headers = FORM,
        )
        resets = await get_statuses(
            app,
            [f"/auth/users/{i}/reset" for i in range(20)],
            method = "POST",
        )

        assert (logins.count(200), resets.count(200)) == (3, 2)

    @pytest.mark.asyncio
    async def test_routes_below_the_prefix_share_the_default_rules(
        self,
        app: FastAPI,
    ) -> None:
        sessions = await get_statuses(app, ["/auth/session"] * 3)
        logouts = await get_statuses(app, ["/auth/logout"] * 3, method = "POST")

        assert (sessions.count(200), logouts.count(200)) == (3, 2)

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("delays")
    async def test_documented_rejection_is_the_one_clients_get(
        self,
        app: FastAPI,
        frozen_time: time_machine.Traveller,
    ) -> None:
        documented = json.loads(JSON_BLOCK.search(read("examples/USAGE.md"))[1])

        frozen_time.shift(15)
        *_, rejected = await get_responses(app, ["/data"] * 101)

        assert rejected.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert rejected.json() == documented


def start_example(monkeypatch: pytest.MonkeyPatch) -> uvicorn.Config:
    """
    Start examples/app.py with memory storage in place of Redis, and
    return what uvicorn would serve
    """
    started = []

    def run(*arguments: Any, **options: Any) -> None:
        """
        Note how uvicorn would be started, and start nothing
        """
        started.append(uvicorn.Config(*arguments, log_config = None, **options))

    monkeypatch.setattr(uvicorn, "run", run)
    module = runpy.run_path(str(PROJECT / EXAMPLE), run_name = "__main__")
    module["limiter"]._storage = MemoryStorage()

    [config] = started
    config.load()
    return config


class TestExampleApp:
    """
    Tests for examples/app.py
    """
    @pytest.fixture
    def app(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        """
        Load the example the way uvicorn serves it when it is started
        """
        return start_example(monkeypatch).loaded_app

    @pytest.mark.asyncio
    async def test_documented_login_works_three_times(self, app: Any) -> None:
        async with LifespanManager(app):
            statuses = await get_statuses(
                app,
                ["/auth/login"] * 4,
                method = "POST",
                content = "username=test&password=test",
                headers = FORM,
            )

        assert statuses == [200, 200, 200, HTTP_420_ENHANCE_YOUR_CALM]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("client_ip", [TEST_IP_LOCALHOST, TEST_PEER])
    async def test_spoofed_addresses_do_not_get_more_logins(
        self,
        app: Any,
        client_ip: str,
    ) -> None:
        async with LifespanManager(app):
            allowed = 0
            for i in range(50):
                statuses = await get_statuses(
                    app,
                    ["/auth/login"],
                    method = "POST",
                    client_ip = client_ip,
                    content = f"username=admin&password=guess-{i}",
                    headers = {
                        **FORM,
                        "X-Forwarded-For": f"198.51.100.{i}"
                    },
                )
                allowed += statuses.count(200)

        assert allowed == 3

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("path",
         "fields"),
        [
            ("/auth/login",
             "username=test&password=test"),
            ("/auth/register",
             "username=test&email=test@example.com&password=test"),
            ("/auth/forgot-password",
             "email=test@example.com"),
        ],
    )
    async def test_credentials_are_read_from_the_body_only(
        self,
        app: Any,
        path: str,
        fields: str,
    ) -> None:
        async with LifespanManager(app):
            [in_body] = await get_statuses(
                app,
                [path],
                method = "POST",
                content = fields,
                headers = FORM,
            )
            [in_url] = await get_statuses(app, [f"{path}?{fields}"], method = "POST")

        assert (in_body, in_url) == (200, 422)

    @pytest.mark.asyncio
    async def test_user_endpoints_share_their_documented_limit(self, app: Any) -> None:
        async with LifespanManager(app):
            profiles = await get_statuses(app, ["/api/me"] * 40)
            dashboards = await get_statuses(app, ["/api/dashboard"] * 40)

        assert (profiles.count(200), dashboards.count(200)) == (40, 20)

    @pytest.mark.asyncio
    async def test_middleware_limits_what_has_no_limit_of_its_own(
        self,
        app: Any,
    ) -> None:
        allowed = {}
        async with LifespanManager(app):
            for path in ("/admin/users", "/admin/stats", "/openapi.json", "/health"):
                statuses = await get_statuses(app, [path] * 210)
                allowed[path] = statuses.count(200)

        assert allowed == {
            "/admin/users": 30,
            "/admin/stats": 30,
            "/openapi.json": 200,
            "/health": 210,
        }

    @pytest.mark.asyncio
    async def test_server_does_not_start_if_a_middleware_has_a_mistake(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        config = start_example(monkeypatch)
        config.app.add_middleware(
            SlowDownMiddleware,
            limiter = RateLimiter(),
            threshold_limit = "five/minute",
        )
        server = LifespanOn(config)

        await server.startup()

        assert server.should_exit is True

    @pytest.mark.parametrize("document", ["learn/00-OVERVIEW.md", "examples/USAGE.md"])
    def test_server_listens_where_the_documents_send_the_reader(
        self,
        monkeypatch: pytest.MonkeyPatch,
        document: str,
    ) -> None:
        monkeypatch.delenv("APP_PORT", raising = False)
        config = start_example(monkeypatch)
        urls = re.findall(r"http://([\w.]+:\d+)", read(document))

        assert set(urls) == {f"{config.host}:{config.port}"}
        assert config.host == TEST_IP_LOCALHOST

    def test_port_can_be_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("APP_PORT", "48291")

        assert start_example(monkeypatch).port == 48291

    def test_redis_port_is_the_one_compose_publishes(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def get_port() -> int:
            example = runpy.run_path(str(PROJECT / EXAMPLE))
            return example["settings"].storage.REDIS_URL.port

        monkeypatch.delenv("REDIS_PORT", raising = False)
        assert get_port() == 6767

        monkeypatch.setenv("REDIS_PORT", "48291")
        assert get_port() == 48291


class TestCompose:
    """
    Tests for examples/docker-compose.yml
    """
    def test_ports_are_published_on_loopback(self) -> None:
        published = re.findall(r'- "(\S+):6379"', read(COMPOSE_FILE))

        assert published == ["127.0.0.1:${REDIS_PORT:-6767}"]

    def test_documents_use_the_published_port(self) -> None:
        documents = "".join(read_documents().values())

        assert set(re.findall(r"redis://localhost:(\d+)", documents)) == {"6767"}

    def test_documents_start_it_from_the_project_directory(self) -> None:
        documents = "".join(read_documents().values())

        commands = set(re.findall(r"^docker compose .*", documents, re.MULTILINE))

        assert commands == {f"docker compose -f {COMPOSE_FILE} up -d"}


class GCRAStorage:
    """
    Storage with nothing but the two methods the GCRA example asks for
    """
    def __init__(self) -> None:
        self.states: dict[str, float] = {}

    async def get_gcra_state(self, key: str) -> float | None:
        """
        Get the arrival time that was stored last
        """
        return self.states.get(key)

    async def set_gcra_state(self, key: str, tat: float, ttl: int) -> None:
        """
        Store an arrival time
        """
        assert ttl > 0
        self.states[key] = tat


class TestChallenges:
    """
    Tests for learn/04-CHALLENGES.md
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "test",
        [
            "test_burst_then_steady_rate",
            "test_rejected_requests_do_not_use_up_another_rule",
            "test_rounding_does_not_cost_a_request",
        ],
    )
    async def test_gcra_example_passes_its_own_tests(
        self,
        tmp_path: Path,
        test: str,
    ) -> None:
        challenge = read("learn/04-CHALLENGES.md").partition("### Challenge 9")[2]
        example = challenge.partition("\n## ")[0]
        script = tmp_path / "gcra.py"
        script.write_text("\n".join(PYTHON_BLOCK.findall(example)))

        await runpy.run_path(str(script))[test](GCRAStorage())


class TestSettings:
    """
    Tests for the settings the documents name
    """
    @pytest.mark.parametrize("document", read_documents())
    def test_documented_variables_exist(self, document: str) -> None:
        existing = {
            f"{group.model_config['env_prefix']}{name}".upper()
            for group in SETTINGS
            for name in group.model_fields
        }

        outside_python = PYTHON_BLOCK.sub("", read(document))

        assert set(VARIABLE.findall(outside_python)) <= existing


class TestJustfile:
    """
    Tests for the justfile
    """
    def test_every_tool_comes_with_the_development_setup(self) -> None:
        pyproject = tomllib.loads(read("pyproject.toml"))
        requirements = [
            *pyproject["project"]["optional-dependencies"]["dev"],
            *pyproject["dependency-groups"]["dev"],
        ]
        packages = [re.match(r"[\w-]+", line)[0] for line in requirements]
        installed = {name.removesuffix("-fmt") for name in packages}

        commands = re.findall(r"^    (\w.*)", read("justfile"), re.MULTILINE)
        tools = set(re.findall(r"^uv run (\S+)", "\n".join(commands), re.MULTILINE))

        assert all(command.startswith("uv ") for command in commands)
        assert {"pytest"} <= tools <= installed


class TestPackageMetadata:
    """
    Tests for what the package index shows about the package
    """
    @pytest.fixture
    def project(self) -> dict[str, Any]:
        """
        Read the [project] table
        """
        return tomllib.loads(read("pyproject.toml"))["project"]

    def test_python_version_is_the_same_everywhere(
        self,
        project: dict[str,
                      Any],
    ) -> None:
        documents = "".join(read_documents().values())
        classifiers = "".join(project["classifiers"])

        required = project["requires-python"].removeprefix(">=")
        documented = set(re.findall(r"[Pp]ython[ :-](3\.\d+)", documents))
        classified = set(re.findall(r"Python :: (3\.\d+)", classifiers))

        assert documented == classified == {required}

    def test_readme_names_the_versions_that_are_required(
        self,
        project: dict[str,
                      Any],
    ) -> None:
        [sentence] = re.findall(r"^Version 2 needs .*", read("README.md"), re.MULTILINE)
        documented = re.findall(r"([\w-]+) (\d+\.\d+)", sentence.lower())

        requirements = "\n".join(project["dependencies"])
        required = re.findall(r"^([\w-]+).*>=(\d+\.\d+)", requirements, re.MULTILINE)

        assert documented
        assert set(documented) <= set(required)

    def test_license_is_the_one_that_ships(self, project: dict[str, Any]) -> None:
        text = read("LICENSE")

        assert "GNU AFFERO GENERAL PUBLIC LICENSE" in text
        assert project["license"] == "AGPL-3.0-only"
        assert not [name for name in project["classifiers"] if "License" in name]

    def test_version_is_the_one_the_package_reports(
        self,
        project: dict[str,
                      Any],
    ) -> None:
        assert project["version"] == fastapi_420.__version__
