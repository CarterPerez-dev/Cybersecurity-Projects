"""
©AngelaMos | 2026
test_deployment.py

Tests for the files that set up, build and run the platform

They read the compose files, the Dockerfiles and the nginx configuration,
and run setup.sh on a copy. No container is started.

Tests:
  setup.sh generates missing secrets and keeps every value that is set
  No stack starts without its secrets, and all parts agree on the passwords
  Every setting is read and changes something, the dev server finds the backend
  Production publishes nginx alone, and every port is on 127.0.0.1
  Connection pools and password hashes of all workers fit into their limits
  A container is healthy without the ones behind it, and nginx waits longest
  nginx forwards the real address, sends its headers and limits the body

Connects to:
  config.py, security.py - Settings, deadlines, limits of a report, DUMMY_HASH
  setup.sh, justfile, .env.example - copied into a folder of the test
  compose.yml, dev.compose.yml, cloudflared.compose.yml - under test
  vite.config.ts, api.config.ts - read two of the settings
"""

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import argon2
import pytest
import yaml
from dotenv import dotenv_values

from config import (
    DATABASE_CONNECT_TIMEOUT_SECONDS,
    DATABASE_POOL_TIMEOUT_SECONDS,
    DATABASE_STATEMENT_TIMEOUT_SECONDS,
    HEALTH_CHECK_TIMEOUT_SECONDS,
    PASSWORD_HASHING_THREADS,
    REDIS_TIMEOUT_SECONDS,
    REPORT_DESCRIPTION_MAX_LENGTH,
    REPORT_IMPACT_MAX_LENGTH,
    REPORT_STEPS_MAX_LENGTH,
    REPORT_TITLE_MAX_LENGTH,
    Settings,
)
from conftest import ROOT_PATH
from core.security import DUMMY_HASH


PROJECT_ROOT = Path(__file__).resolve().parents[3]

BASH = shutil.which("bash")
JUST = shutil.which("just")

COMPOSE_FILES = ["compose.yml", "dev.compose.yml"]
SECRETS = ["SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD"]

WITHOUT_A_VALUE = [
    "",
    "{name}",
    "{name}= ",
    "{name}=\r",
    '{name}=""',
    "{name}=''",
    '{name}="" # generate one',
    "{name}= # generate one",
    "export {name}=",
    "# {name}=an old one",
]
WITH_A_VALUE = [
    'POSTGRES_PASSWORD="mine"',
    "POSTGRES_PASSWORD=mine # from the old server",
    "POSTGRES_PASSWORD = mine",
    "export POSTGRES_PASSWORD=mine",
]
WITH_A_COLON = [
    "{name}: {value}",
    "{name}:{value}",
    "  export {name} : {value}",
]

FIRST_REVISION = "801b86be184b"
MIGRATION_RECIPES = [
    ["migrate",
     "head"],
    ["migration",
     "add a column"],
    ["rollback"],
    ["db-history"],
    ["db-current"],
]

POSTGRES_DATA_MOUNT = "/var/lib/postgresql"
POSTGRES_MAX_CONNECTIONS = 100
POSTGRES_RESERVED_CONNECTIONS = 3

IDLE_BACKEND_MIB = 400

CLOSING_SECONDS = 2

READ_VITE = ["vite.config.ts", "src/core/api/api.config.ts"]
READ_BY_UVICORN = {"FORWARDED_ALLOW_IPS"}

ESCAPED_CHARACTER = r"\u4e2d"
MAX_BODY_BYTES = 1024**2

NGINX_THAT_MERGES_HEADERS = (1, 30)

VARIABLE = re.compile(r"\$\{(\w+)(?:(:[-?])([^}]*))?\}")

pytestmark = pytest.mark.skipif(
    not (PROJECT_ROOT / "compose.yml").is_file(),
    reason = "the deployment files are not here, the dev container only has backend/",
)


def services(compose_file: str) -> dict[str, Any]:
    """
    Service definitions of one compose file
    """
    text = (PROJECT_ROOT / compose_file).read_text()
    return yaml.safe_load(text)["services"]


def interpolate(text: str, values: dict[str, str]) -> str:
    """
    Substitute variables the way compose does

    Raises:
        LookupError: If a ${NAME:?message} variable is missing or blank
    """
    def substitute(match: re.Match[str]) -> str:
        """
        Return the value of a variable, or the default written behind its name
        """
        name, operator, argument = match.groups()
        value = values.get(name, "")
        if value or operator is None:
            return value
        if operator == ":?":
            raise LookupError(argument)
        return argument

    return VARIABLE.sub(substitute, text)


def environment(service: dict[str, Any], values: dict[str, str]) -> dict[str, str]:
    """
    Environment compose sets on a service, with variables substituted
    """
    return dict(
        interpolate(entry,
                    values).split("=",
                                  1) for entry in service["environment"]
    )


def production_workers() -> int:
    """
    Number of worker processes the production image starts
    """
    dockerfile = PROJECT_ROOT / "infra" / "docker" / "fastapi.prod.dockerfile"
    return int(re.search(r"--workers (\d+)", dockerfile.read_text())[1])


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """
    Fresh clone as far as the setup steps are concerned
    """
    for name in (".env.example", "setup.sh", "justfile"):
        shutil.copy(PROJECT_ROOT / name, tmp_path)
    return tmp_path


def run_setup(checkout: Path) -> dict[str, str]:
    """
    Run the setup script and return the environment file it leaves behind
    """
    subprocess.run([BASH, "setup.sh"], cwd = checkout, check = True)
    return {
        name: value or ""
        for name, value in dotenv_values(checkout / ".env").items()
    }


def test_setup_generates_every_secret(checkout: Path):
    """
    No two secrets and no two installations share a value
    """
    first = run_setup(checkout)
    (checkout / ".env").unlink()
    second = run_setup(checkout)

    generated = [values[name] for values in (first, second) for name in SECRETS]
    assert all(re.fullmatch(r"[0-9a-f]{64}", value) for value in generated)
    assert len(set(generated)) == len(generated)


def test_setup_keeps_values_that_are_already_set(checkout: Path):
    """
    Running it again fills what is blank and changes nothing else
    """
    first = run_setup(checkout)
    env_file = checkout / ".env"
    env_file.write_text(
        env_file.read_text().replace(
            f"REDIS_PASSWORD={first['REDIS_PASSWORD']}",
            "REDIS_PASSWORD="
        ).replace("ADMIN_EMAIL=",
                  "ADMIN_EMAIL=root@example.com")
    )

    second = run_setup(checkout)

    assert second["REDIS_PASSWORD"] != first["REDIS_PASSWORD"]
    assert second == {
        **first,
        "ADMIN_EMAIL": "root@example.com",
        "REDIS_PASSWORD": second["REDIS_PASSWORD"],
    }


@pytest.mark.parametrize("name", SECRETS)
@pytest.mark.parametrize("line", WITHOUT_A_VALUE)
def test_setup_completes_a_file_that_lacks_a_secret(
    checkout: Path,
    name: str,
    line: str,
):
    """
    Compose sends everybody here who has no value for it, however it is missing
    """
    first = run_setup(checkout)
    env_file = checkout / ".env"
    env_file.write_text(
        env_file.read_text().replace(f"{name}={first[name]}",
                                     line.format(name = name))
    )

    second = run_setup(checkout)

    assert re.fullmatch(r"[0-9a-f]{64}", second[name])
    assert second == {**first, name: second[name]}


@pytest.mark.parametrize("line", WITH_A_VALUE)
def test_setup_keeps_a_secret_however_it_is_written(checkout: Path, line: str):
    """
    A password that the database already knows must not be replaced
    """
    first = run_setup(checkout)
    env_file = checkout / ".env"
    env_file.write_text(
        env_file.read_text().replace(
            f"POSTGRES_PASSWORD={first['POSTGRES_PASSWORD']}",
            line,
        )
    )

    assert run_setup(checkout) == {**first, "POSTGRES_PASSWORD": "mine"}


@pytest.mark.parametrize("name", SECRETS)
@pytest.mark.parametrize("line", WITH_A_COLON)
def test_setup_reads_a_colon_like_an_equals_sign(
    checkout: Path,
    name: str,
    line: str,
):
    """
    Compose does, and a second line for the same name would replace the password in use
    """
    first = run_setup(checkout)
    env_file = checkout / ".env"
    filled, blank = [line.format(name = name, value = value) for value in ("mine", "")]

    env_file.write_text(env_file.read_text().replace(f"{name}={first[name]}", filled))
    subprocess.run([BASH, "setup.sh"], cwd = checkout, check = True)
    kept = env_file.read_text()
    env_file.write_text(kept.replace(filled, blank))
    second = run_setup(checkout)

    assert [text for text in kept.splitlines() if name in text] == [filled]
    assert re.fullmatch(r"[0-9a-f]{64}", second[name])
    assert second == {**first, name: second[name]}


def test_setup_fails_if_it_cannot_generate_a_secret(checkout: Path):
    """
    No file at all is better than one that is called ready and lacks a value
    """
    broken = checkout / "bin" / "openssl"
    broken.parent.mkdir()
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)

    result = subprocess.run(
        [BASH,
         "setup.sh"],
        cwd = checkout,
        env = {"PATH": f"{broken.parent}{os.pathsep}{os.environ['PATH']}"},
        capture_output = True,
        text = True,
        check = False,
    )

    assert result.returncode != 0
    assert "ready" not in result.stdout
    assert not (checkout / ".env").exists()


def test_setup_leaves_the_secrets_readable_by_the_owner_only(checkout: Path):
    """
    Other users of the machine cannot read the generated file
    """
    run_setup(checkout)

    assert stat.S_IMODE((checkout / ".env").stat().st_mode) == 0o600


@pytest.mark.skipif(JUST is None, reason = "just is not installed")
def test_just_runs_with_any_environment_file_compose_accepts(checkout: Path):
    """
    An unquoted value with a space in it does not stop the command runner
    """
    (checkout / ".env").write_text("APP_NAME=Acme Security\n")

    result = subprocess.run(
        [JUST],
        cwd = checkout,
        capture_output = True,
        text = True,
        check = False,
    )

    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(JUST is None, reason = "just is not installed")
@pytest.mark.parametrize("recipe", MIGRATION_RECIPES)
def test_migration_recipes_run_where_the_repository_is_mounted(recipe: list[str]):
    """
    A revision that is generated inside of an image is gone after the next build, and a
    database that was upgraded to it then stops the backend from starting
    """
    command = subprocess.run(
        [JUST,
         "--dry-run",
         *recipe],
        cwd = PROJECT_ROOT,
        capture_output = True,
        text = True,
        check = True,
    ).stderr

    compose_file = re.search(r"docker compose -f (\S+)", command)
    stack = services(compose_file[1] if compose_file else "compose.yml")
    assert "./backend:/app" in stack["backend"].get("volumes", [])


def test_alembic_finds_the_app_from_the_backend_directory():
    """
    Migrations can be run outside of the images, which set PYTHONPATH
    """
    environment = {
        name: value
        for name, value in os.environ.items()
        if name != "PYTHONPATH"
    }

    result = subprocess.run(
        [sys.executable,
         "-m",
         "alembic",
         "upgrade",
         FIRST_REVISION,
         "--sql"],
        cwd = PROJECT_ROOT / "backend",
        env = environment,
        capture_output = True,
        text = True,
        check = False,
    )

    assert result.returncode == 0, result.stderr
    assert "CREATE TABLE users" in result.stdout


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_starts_with_the_environment_compose_gives_it(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    compose_file: str,
):
    """
    The generated file is all a new installation needs
    """
    values = run_setup(checkout)
    backend = environment(services(compose_file)["backend"], values)
    for name, value in {**values, **backend}.items():
        monkeypatch.setenv(name, value)

    settings = Settings(_env_file = None)

    assert settings.ENVIRONMENT.value == backend["ENVIRONMENT"]
    assert settings.ADMIN_EMAIL is None


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_and_servers_agree_on_the_passwords(checkout: Path, compose_file: str):
    """
    Postgres and Redis expect the passwords the backend sends
    """
    values = run_setup(checkout)
    stack = services(compose_file)
    backend = environment(stack["backend"], values)
    redis_command = [interpolate(part, values) for part in stack["redis"]["command"]]

    assert f":{values['POSTGRES_PASSWORD']}@db:" in backend["DATABASE_URL"]
    assert f":{values['REDIS_PASSWORD']}@redis:" in backend["REDIS_URL"]
    assert environment(stack["db"],
                       values)["POSTGRES_PASSWORD"] == values["POSTGRES_PASSWORD"]
    assert redis_command[-2 :] == ["--requirepass", values["REDIS_PASSWORD"]]


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
@pytest.mark.parametrize("name", SECRETS)
def test_stack_does_not_start_without_a_secret(compose_file: str, name: str):
    """
    A missing secret is an error that names the fix, never a well known default
    """
    values = {**dict.fromkeys(SECRETS, "set"), name: ""}

    with pytest.raises(LookupError, match = "just setup"):
        interpolate((PROJECT_ROOT / compose_file).read_text(), values)


def test_only_the_tunnel_needs_a_tunnel_token():
    """
    cloudflared exits at once without a token, and Docker would start it again forever
    """
    values = dict.fromkeys(SECRETS, "set")
    tunnel = (PROJECT_ROOT / "cloudflared.compose.yml").read_text()

    interpolate((PROJECT_ROOT / "compose.yml").read_text(), values)
    assert "cloudflared" not in services("compose.yml")
    with pytest.raises(LookupError, match = r"set it in \.env"):
        interpolate(tunnel, values)


def test_dev_frontend_installs_new_packages_when_it_starts():
    """
    Its packages are in a volume, and a new image does not replace what is in there
    """
    dockerfile = PROJECT_ROOT / "infra" / "docker" / "vite.dev.dockerfile"
    volumes = services("dev.compose.yml")["frontend"]["volumes"]
    start = re.search(r"^CMD (.+)$", dockerfile.read_text(), re.MULTILINE)[1]

    assert "frontend_modules:/app/node_modules" in volumes
    assert "pnpm install && exec pnpm dev" in start


def test_dev_frontend_reaches_the_backend_without_nginx():
    """
    Its own port shows the same pages, and inside of its container nothing is on localhost
    """
    stack = services("dev.compose.yml")
    frontend, backend = stack["frontend"], stack["backend"]
    port = backend["ports"][0].split(":")[-1]

    assert environment(frontend, {})["VITE_API_TARGET"] == f"http://backend:{port}"
    assert set(frontend["networks"]) & set(backend["networks"])


def test_vite_on_the_host_finds_the_backend_of_the_dev_stack():
    """
    Whoever runs only the frontend outside of Docker needs nothing but the sample file
    """
    example = dotenv_values(PROJECT_ROOT / ".env.example")

    assert example["VITE_API_TARGET"] == (
        f"http://localhost:{example['BACKEND_HOST_PORT']}"
    )


def test_every_setting_is_read_by_something():
    """
    A setting that does nothing lets somebody look for the mistake in the wrong place
    """
    app = "".join(
        path.read_text() for path in (PROJECT_ROOT / "backend" / "app").rglob("*.py")
    )
    compose = "".join(path.read_text() for path in PROJECT_ROOT.glob("*compose.yml"))
    vite = "".join((PROJECT_ROOT / "frontend" / name).read_text() for name in READ_VITE)
    read_by_the_app = set(re.findall(r"(?:settings|self)\.([A-Z_]+)\b", app))
    read_by_vite = set(re.findall(r"env\.(\w+)", vite))
    read_by_compose = {name for name, *_ in VARIABLE.findall(compose)}
    read = read_by_the_app | read_by_vite | read_by_compose | READ_BY_UVICORN
    set_by_compose = {
        entry.split("=")[0]
        for name in COMPOSE_FILES
        for entry in services(name)["backend"]["environment"]
    }

    assert Settings.model_fields.keys() <= read_by_the_app
    assert dotenv_values(PROJECT_ROOT / ".env.example").keys() <= read
    assert set_by_compose <= read


def test_every_setting_of_the_sample_file_changes_something():
    """
    What compose gives the backend as a fixed value wins over the same name in .env
    """
    fixed = [
        {
            entry.split("=")[0]
            for entry in services(name)["backend"]["environment"]
            if not VARIABLE.search(entry)
        }
        for name in COMPOSE_FILES
    ]
    example = dotenv_values(PROJECT_ROOT / ".env.example")

    assert example.keys() & set.intersection(*fixed) == set()


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_health_of_the_backend_container_depends_on_the_app_alone(compose_file: str):
    """
    A database that is away for a moment is no reason to call every backend unhealthy
    """
    checks = [str(services(compose_file)["backend"]["healthcheck"]["test"])]
    dockerfile = PROJECT_ROOT / "infra" / "docker" / "fastapi.prod.dockerfile"
    checks += re.findall(r"^HEALTHCHECK .+\n.+$", dockerfile.read_text(), re.MULTILINE)

    assert len(checks) == 2
    for check in checks:
        assert re.findall(r"http://localhost:8000(/[^']*)'", check) == ["/health"]


@pytest.mark.parametrize("config", ["dev.nginx", "prod.nginx"])
def test_backend_gives_up_on_the_database_before_nginx_gives_up_on_the_backend(
    config: str,
):
    """
    A request can wait for the limiter, for a free connection and for an answer on it
    """
    text = (PROJECT_ROOT / "infra" / "nginx" / config).read_text()
    api = re.search(r"location /api/ \{.*?\n    \}", text, re.DOTALL)[0]
    patience = int(re.search(r"proxy_read_timeout (\d+)s;", api)[1])

    longest = REDIS_TIMEOUT_SECONDS + DATABASE_POOL_TIMEOUT_SECONDS + max(
        DATABASE_CONNECT_TIMEOUT_SECONDS,
        DATABASE_STATEMENT_TIMEOUT_SECONDS + CLOSING_SECONDS,
    )
    assert longest < patience
    assert HEALTH_CHECK_TIMEOUT_SECONDS < DATABASE_STATEMENT_TIMEOUT_SECONDS


def test_production_publishes_nginx_only():
    """
    The database and the cache are reachable inside the compose network alone
    """
    published = [
        name for name, service in services("compose.yml").items() if "ports" in service
    ]

    assert published == ["nginx"]


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_ports_are_published_on_loopback(compose_file: str):
    """
    Docker opens a published port past the host firewall unless it is bound
    """
    ports = [
        port for service in services(compose_file).values()
        for port in service.get("ports", [])
    ]

    assert ports
    assert all(port.startswith("127.0.0.1:") for port in ports)


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_published_ports_have_different_defaults(compose_file: str):
    """
    A stack started without an environment file does not collide with itself
    """
    ports = [
        interpolate(port,
                    {}).split(":")[-2]
        for service in services(compose_file).values()
        for port in service.get("ports", [])
    ]

    assert len(set(ports)) == len(ports)


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_database_volume_is_mounted_where_the_image_accepts_it(compose_file: str):
    """
    Postgres 18 images refuse to start with a volume at the older data path
    """
    volumes = services(compose_file)["db"]["volumes"]

    assert volumes == [f"postgres_data:{POSTGRES_DATA_MOUNT}"]


def test_connection_pools_of_all_workers_fit_into_postgres():
    """
    Every worker can fill its pool without exhausting the server
    """
    example = dotenv_values(PROJECT_ROOT / ".env.example")
    available = POSTGRES_MAX_CONNECTIONS - POSTGRES_RESERVED_CONNECTIONS

    for pool_size, overflow in (
        (Settings.model_fields["DB_POOL_SIZE"].default,
         Settings.model_fields["DB_MAX_OVERFLOW"].default),
        (int(example["DB_POOL_SIZE"]),
         int(example["DB_MAX_OVERFLOW"])),
    ):
        assert production_workers() * (pool_size + overflow) < available


def test_password_hashes_of_all_workers_fit_into_the_memory_limit():
    """
    A burst of sign-ups cannot get a worker killed for the memory it uses
    """
    resources = services("compose.yml")["backend"]["deploy"]["resources"]
    limit_mib = int(resources["limits"]["memory"].removesuffix("G")) * 1024
    hash_mib = argon2.extract_parameters(DUMMY_HASH).memory_cost / 1024
    simultaneous_hashes = production_workers() * PASSWORD_HASHING_THREADS

    assert IDLE_BACKEND_MIB + simultaneous_hashes * hash_mib < limit_mib


@pytest.mark.parametrize(
    "dockerfile",
    ["fastapi.prod.dockerfile",
     "fastapi.dev.dockerfile"]
)
def test_server_knows_the_path_that_nginx_takes_off(dockerfile: str):
    """
    Without it the docs ask for /openapi.json, and nginx answers with the frontend
    """
    text = (PROJECT_ROOT / "infra" / "docker" / dockerfile).read_text()

    assert f"--root-path {ROOT_PATH} " in text


@pytest.mark.parametrize("config", ["nginx.conf", "nginx.prod.conf"])
def test_nginx_takes_the_longest_report_and_nothing_much_larger(config: str):
    """
    The backend needs up to 25 times the size of a body to parse it, so a few large ones
    at the same moment would get its workers killed for the memory they use
    """
    text = (PROJECT_ROOT / "infra" / "nginx" / config).read_text()
    limit = int(re.search(r"client_max_body_size (\d+)m;", text)[1]) * 1024**2
    characters = (
        REPORT_TITLE_MAX_LENGTH + REPORT_DESCRIPTION_MAX_LENGTH +
        REPORT_STEPS_MAX_LENGTH + REPORT_IMPACT_MAX_LENGTH
    )

    assert characters * len(ESCAPED_CHARACTER) < limit
    assert limit <= MAX_BODY_BYTES


@pytest.mark.parametrize("config", ["dev.nginx", "prod.nginx"])
def test_nginx_replaces_the_forwarded_address(config: str):
    """
    The backend believes what nginx forwards, so nginx must not pass on a client's word
    """
    text = (PROJECT_ROOT / "infra" / "nginx" / config).read_text()
    forwarded = re.findall(r"proxy_set_header X-Forwarded-For (\S+);", text)

    assert forwarded
    assert set(forwarded) == {"$remote_addr"}


def test_nginx_sends_the_security_headers_with_every_page():
    """
    A location that adds a header of its own drops those of the server, unless nginx is
    told to merge them, and an nginx that is too old for that does not start
    """
    config = (PROJECT_ROOT / "infra" / "nginx" / "prod.nginx").read_text()
    server_level, *_ = config.partition("location ")
    dockerfile = PROJECT_ROOT / "infra" / "docker" / "frontend-builder.prod.dockerfile"
    version = re.search(
        r"^FROM nginx:(\d+)\.(\d+)",
        dockerfile.read_text(),
        re.MULTILINE
    )

    assert "add_header X-Frame-Options" in server_level
    assert "add_header_inherit merge;" in server_level
    assert tuple(map(int, version.groups())) >= NGINX_THAT_MERGES_HEADERS


def test_nginx_takes_the_address_the_nearest_proxy_added():
    """
    Visitors on the local network have private addresses too. If nginx skipped those,
    it would take the entry in front, which is whatever the visitor wrote there
    """
    text = (PROJECT_ROOT / "infra" / "nginx" / "nginx.prod.conf").read_text()

    assert "real_ip_header X-Forwarded-For;" in text
    assert "real_ip_recursive on;" not in text
