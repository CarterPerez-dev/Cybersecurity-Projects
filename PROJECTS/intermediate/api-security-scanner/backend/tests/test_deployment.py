"""
©AngelaMos | 2026
test_deployment.py

Tests that the files around the backend agree with its settings

All these files are only read, and no container is started.
TestClientsBehindNginx logs in through uvicorn's proxy middleware with the
addresses that the compose files trust.

Tests:
  pyproject.toml, package.json - license, and the version of the API
  .pre-commit-config.yaml - has the commands of this project in the right place
  compose files, .env.example, justfile - defaults, keys, and recipes
  nginx configs, api.ts - outlast all tests together and a slow database
  learn/02 to learn/04 - the time limits they recommend do so as well
  constants.ts, app.tsx - limits, lists, and an answer that the pages repeat
  login limit - counts clients behind nginx one by one

Connects to:
  config.py, enums.py - the settings, and the number of tests in a scan
  factory.py, main.py - create_app() and the app
  conftest.py, accounts.py - client and OWNER
"""

import json
import re
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Any

import pytest
import yaml
from dotenv import dotenv_values
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from config import BCRYPT_MAX_PASSWORD_BYTES, Settings, settings
from core.database import engine
from core.enums import ScanStatus, Severity
from core.enums import TestType as ScanTest
from factory import create_app
from main import app
from tests.accounts import OWNER


PROJECT = Path(__file__).resolve().parents[2]
COMPOSE_FILES = ["compose.yml", "dev.compose.yml"]
NGINX_CONFIGS = ["prod.nginx", "dev.nginx"]

DOCKER_GATEWAY = "172.20.0.1"
NGINX_CONTAINER = ("172.20.0.5", 40_000)
UVICORN_DEFAULT_TRUST = "127.0.0.1"
NGINX_BEFORE_HEADER_MERGE = (1, 29)


def read_compose(compose_file: str) -> dict[str, Any]:
    """
    Parse a compose file
    """
    return yaml.safe_load((PROJECT / compose_file).read_text())


def backend_environment(compose_file: str) -> dict[str, Any]:
    """
    Read what a compose file passes to the backend
    """
    return read_compose(compose_file)["services"]["backend"]["environment"]


def with_defaults(value: str) -> str:
    """
    Resolve ${NAME:-default} the way compose does without an .env file
    """
    return re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", value)


class TestPackageMetadata:
    """
    What pyproject.toml and package.json say about the project
    """

    backend = tomllib.loads((PROJECT / "backend" / "pyproject.toml").read_text())
    frontend = json.loads((PROJECT / "frontend" / "package.json").read_text())

    def test_license_is_the_one_of_the_project(self) -> None:
        title, version = (PROJECT / "LICENSE").read_text().split("\n")[: 2]

        assert title.strip() == "GNU AFFERO GENERAL PUBLIC LICENSE"
        assert version.strip().startswith("Version 3,")
        assert self.backend["project"]["license"] == "AGPL-3.0-only"
        assert self.frontend["license"] == "AGPL-3.0-only"

    def test_version_is_the_one_that_the_api_reports(self) -> None:
        assert self.backend["project"]["version"] == settings.VERSION
        assert self.frontend["version"] == settings.VERSION


def test_hooks_with_a_command_of_this_project_are_local() -> None:
    config = yaml.safe_load((PROJECT / ".pre-commit-config.yaml").read_text())
    misplaced = [
        hook["id"]
        for source in config["repos"]
        for hook in source["hooks"]
        if ("entry" in hook) != (source["repo"] == "local")
    ]

    assert misplaced == []


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_database_url_names_an_installed_driver(compose_file: str) -> None:
    url = with_defaults(backend_environment(compose_file)["DATABASE_URL"])

    assert create_engine(url).dialect.name == "postgresql"


def test_app_creation_leaves_no_connection_for_workers_to_share() -> None:
    create_app()

    assert engine.pool.checkedin() == 0


def test_production_stack_does_not_start_without_a_signing_key() -> None:
    assert backend_environment("compose.yml")["SECRET_KEY"].startswith("${SECRET_KEY:?")


def test_development_signing_key_is_one_the_backend_accepts() -> None:
    key = with_defaults(backend_environment("dev.compose.yml")["SECRET_KEY"])

    assert Settings.reject_guessable_key(key) == key


@pytest.mark.parametrize(
    ("compose_file",
     "allowed"),
    [("compose.yml",
      "false"),
     ("dev.compose.yml",
      "true")],
)
def test_internal_targets_are_closed_unless_the_stack_is_for_development(
    compose_file: str,
    allowed: str,
) -> None:
    value = backend_environment(compose_file)["SCANNER_ALLOW_PRIVATE_TARGETS"]

    assert value.startswith("${SCANNER_ALLOW_PRIVATE_TARGETS:-")
    assert with_defaults(value) == allowed


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_gets_the_whole_env_file_if_there_is_one(compose_file: str) -> None:
    backend = read_compose(compose_file)["services"]["backend"]

    assert backend["env_file"] == [{"path": ".env", "required": False}]


class TestEnvExample:
    """
    Template of the .env file
    """

    path = PROJECT / ".env.example"
    values = dotenv_values(path)

    def test_every_setting_is_read_somewhere(self) -> None:
        composed = "".join((PROJECT / name).read_text() for name in COMPOSE_FILES)
        listed = re.findall(r"^(?:# )?([A-Z_]+)=", self.path.read_text(), re.MULTILINE)
        unread = [
            name for name in listed
            if name not in settings.model_dump() and f"${{{name}:" not in composed
        ]

        assert self.values.keys() < set(listed)
        assert unread == []

    def test_a_copy_changes_no_setting_of_the_backend(self) -> None:
        assert self.values.keys() & settings.model_dump().keys() - {"SECRET_KEY"}
        assert Settings(_env_file = self.path) == settings

    @pytest.mark.parametrize("compose_file", COMPOSE_FILES)
    def test_a_copy_changes_nothing_in_the_stacks(self, compose_file: str) -> None:
        text = (PROJECT / compose_file).read_text()
        defaults = re.findall(r"\$\{(\w+):-([^}]*)\}", text)

        assert defaults
        for name, default in defaults:
            assert (self.values.get(name) or default) == default, name

    def test_a_copy_still_needs_a_signing_key(self) -> None:
        assert self.values["SECRET_KEY"] == ""


class TestJustfile:
    """
    Recipes in the project root
    """

    text = (PROJECT / "justfile").read_text()

    def test_modules_exist(self) -> None:
        modules = re.findall(r"^mod \w+ '(.+)'$", self.text, re.MULTILINE)

        assert modules
        assert all((PROJECT / module).is_file() for module in modules)

    def test_docker_is_only_used_for_the_stacks_of_this_project(self) -> None:
        commands = re.findall(r"^ +docker (\w+)", self.text, re.MULTILINE)

        assert set(commands) == {"compose"}

    def test_project_name_is_the_one_of_the_production_stack(self) -> None:
        names = re.findall(r"docker compose -p (\S+)", self.text)

        assert set(names) == {read_compose("compose.yml")["name"]}


def longest_scan_seconds(
    tests: int = len(ScanTest),
    seconds_per_test: int = settings.SCANNER_MAX_SECONDS_PER_TEST,
) -> int:
    """
    All tests of a scan, and storing the results on a slow new connection
    """
    return tests * seconds_per_test + 2 * settings.DATABASE_PATIENCE_SECONDS


@pytest.mark.parametrize("config", NGINX_CONFIGS)
def test_nginx_waits_for_the_longest_scan(config: str) -> None:
    text = (PROJECT / "conf" / "nginx" / config).read_text()
    api_location = text.split("location /api/ {")[1].split("}")[0]
    timeout = re.search(r"proxy_read_timeout (\d+)s;", api_location)

    assert timeout is not None
    assert int(timeout[1]) > longest_scan_seconds()


@pytest.mark.parametrize(
    ("lesson",
     "tests"),
    [
        ("02-ARCHITECTURE.md",
         5),
        ("03-IMPLEMENTATION.md",
         5),
        ("04-CHALLENGES.md",
         4),
    ],
    ids = ["fifth test",
           "code of a fifth test",
           "behind Cloudflare"],
)
def test_limit_that_a_lesson_recommends_fits_into_the_wait_it_names(
    lesson: str,
    tests: int,
) -> None:
    advice = re.search(
        r"waits? (\d+) seconds for an? (?:scan|answer)"
        r".+?SCANNER_MAX_SECONDS_PER_TEST\D+(\d+)",
        (PROJECT / "learn" / lesson).read_text(),
        re.DOTALL,
    )

    assert advice is not None
    wait, seconds_per_test = map(int, advice.groups())
    assert longest_scan_seconds(tests, seconds_per_test) < wait


@pytest.mark.parametrize("config", NGINX_CONFIGS)
def test_health_check_of_nginx_sets_its_type_once(config: str) -> None:
    text = (PROJECT / "conf" / "nginx" / config).read_text()
    health = text.split("location /health {")[1].split("}")[0]

    assert "default_type text/plain;" in health
    assert "add_header" not in health


def test_every_page_keeps_the_security_headers() -> None:
    config = (PROJECT / "conf" / "nginx" / "prod.nginx").read_text()
    server = config.split("server {")[1].split("location /")[0]
    image = (PROJECT / "conf" / "docker" / "prod" / "vite.dockerfile").read_text()
    version = re.search(r"^FROM nginx:(\d+)\.(\d+)-alpine$", image, re.MULTILINE)

    assert "add_header_inherit merge;" in server
    assert version is not None
    assert (int(version[1]), int(version[2])) > NGINX_BEFORE_HEADER_MERGE


def test_frontend_waits_for_the_longest_scan() -> None:
    text = (PROJECT / "frontend" / "src" / "lib" / "api.ts").read_text()
    timeout = re.search(r"timeout: (\d+)", text)

    assert timeout is not None
    assert int(timeout[1]) > longest_scan_seconds() * 1000


class TestWhatTheFrontendRepeats:
    """
    Values that the pages and their tests have from the backend
    """

    source = PROJECT / "frontend" / "src"
    constants = (source / "config" / "constants.ts").read_text()

    def test_limits_of_the_forms(self) -> None:
        limits = re.findall(r"^export const (\w+) = (\d+)$", self.constants, re.M)

        assert dict(limits) == {
            "EMAIL_MAX_LENGTH": str(settings.EMAIL_MAX_LENGTH),
            "PASSWORD_MIN_LENGTH": str(settings.PASSWORD_MIN_LENGTH),
            "PASSWORD_MAX_BYTES": str(BCRYPT_MAX_PASSWORD_BYTES),
            "URL_MAX_LENGTH": str(settings.URL_MAX_LENGTH),
            "AUTH_TOKEN_MAX_LENGTH": str(settings.AUTH_TOKEN_MAX_LENGTH),
            "MAX_REQUESTS_PER_TEST": str(settings.SCANNER_MAX_REQUESTS_PER_TEST),
        }

    @pytest.mark.parametrize(
        ("name",
         "members"),
        [
            ("SCAN_TEST_TYPES",
             ScanTest),
            ("SCAN_STATUS",
             ScanStatus),
            ("SEVERITY",
             Severity),
        ],
    )
    def test_values_of_a_result(self, name: str, members: type[StrEnum]) -> None:
        listed = self.constants.split(f"export const {name} = {{")[1].split("}")[0]

        assert re.findall(r": '(\w+)'", listed) == list(members)

    def test_answer_to_an_address_that_is_refused(self, client: TestClient) -> None:
        helper = (self.source / "testing" / "app.tsx").read_text()
        address = OWNER | {"email": "me@homelab.local"}

        refusal = client.post("/auth/register", json = address).json()["detail"][0]
        beginning, reason = refusal["msg"].split(": ")

        assert refusal.keys() == set(re.findall(r"^ {8}(\w+):", helper, re.MULTILINE))
        assert f"`{beginning}: ${{RESERVED_NAME}}`" in helper
        assert f"'{reason}'" in helper
        assert refusal["ctx"] == {"reason": reason}


@pytest.mark.usefixtures("client")
@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
class TestClientsBehindNginx:
    """
    Requests that reach the backend through the nginx container
    """
    @staticmethod
    def log_in(compose_file: str, forwarded_for: str) -> int:
        """
        Send a login the way nginx passes it on
        """
        trusted = backend_environment(compose_file).get(
            "FORWARDED_ALLOW_IPS",
            UVICORN_DEFAULT_TRUST,
        )
        behind_nginx = TestClient(
            ProxyHeadersMiddleware(app,
                                   trusted_hosts = trusted),
            client = NGINX_CONTAINER,
        )
        return behind_nginx.post(
            "/auth/login",
            headers = {
                "X-Forwarded-For": forwarded_for
            },
            json = {
                "email": "nobody@example.com",
                "password": "Wrong1Password"
            },
        ).status_code

    def test_one_client_cannot_use_up_the_logins_of_another(
        self,
        compose_file: str,
    ) -> None:
        attacker = {self.log_in(compose_file, "198.51.100.7") for _ in range(21)}

        assert attacker == {401, 429}
        assert self.log_in(compose_file, "203.0.113.9") == 401

    def test_a_proxy_in_front_of_the_stack_does_not_merge_its_clients(
        self,
        compose_file: str,
    ) -> None:
        attacker = {
            self.log_in(compose_file,
                        f"198.51.100.7, {DOCKER_GATEWAY}")
            for _ in range(21)
        }

        assert attacker == {401, 429}
        assert self.log_in(compose_file, f"203.0.113.9, {DOCKER_GATEWAY}") == 401

    def test_a_client_cannot_pick_its_own_address(self, compose_file: str) -> None:
        answers = {
            self.log_in(compose_file,
                        f"192.0.2.{n}, 198.51.100.7")
            for n in range(21)
        }

        assert answers == {401, 429}
