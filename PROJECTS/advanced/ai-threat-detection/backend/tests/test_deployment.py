"""
©AngelaMos | 2026
test_deployment.py

Tests that the files around the backend fit together: compose
files, images, justfile, .env.example, nginx, and Redis

A tuning setting is only of use if .env.example documents it,
both compose files pass it to the backend, and some code reads
it. The checks also cover the credentials that two containers
have to share: the Redis password, and the API key that the
dashboard's proxy adds for the browser. The proxy may only
answer to names it knows, or a site could borrow that key by
pointing its own name to this machine. The backend has to give
a database up before the healthcheck, the dashboard, and the
proxy give the backend up, and has time to finish its work when
it is stopped. Ports may only be
published on loopback, the production stack may not depend on
networks or volumes of another one, nor on a MaxMind account,
and recipes may only call what their container or
pyproject.toml provides. With an account, the databases of
MaxMind have to reach the backend, and nobody may be stuck
with the updater that brings them. The container entrypoint
and the recipes are run for real, with stand-ins for the
programs they start, which record their arguments and their
environment

The tests read the repository files, so they are skipped
inside the backend image, which does not contain them

Connects to:
  app/config                 - Settings
  core/database              - how long a request and a check
                                may take
  core/enrichment/geoip      - MAXMIND_ASN_FILENAME
  compose.yml                - production stack
  dev.compose.yml            - development stack
  infra/docker/entrypoint.sh - first-start training
  infra/nginx/vigil.conf     - dashboard proxy
  frontend/src/config.ts     - DASHBOARD_HEADERS
  frontend/src/core/api/
    api.config.ts            - how long the dashboard waits
  justfile                   - recipes, and what they start
"""

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml
from sqlalchemy import make_url

from app.config import Settings
from app.core.database import DATABASE_CHECK_SECONDS, DATABASE_REQUEST_SECONDS
from app.core.enrichment.geoip import MAXMIND_ASN_FILENAME


BACKEND = Path(__file__).resolve().parents[1]
PROJECT = BACKEND.parent
COMPOSE_FILES = ["compose.yml", "dev.compose.yml"]
ALL_COMPOSE_FILES = [*COMPOSE_FILES, "dev-log/compose.yml"]

TUNING_HEADING = "# Pipeline Tuning"
SECRETS = ["API_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD"]
MAXMIND_DIRECTORY = "/usr/share/GeoIP"
CLOSING_SECONDS = 2.0
SECONDS_FOR_A_FULL_QUEUE = 60
HOSTILE_ARGUMENT = "two words; touch pwned; $(touch pwned) \"'"

pytestmark = pytest.mark.skipif(
    not (PROJECT / "compose.yml").exists(),
    reason = "deployment files are not part of the backend image",
)
needs_just = pytest.mark.skipif(
    shutil.which("just") is None,
    reason = "just is not installed",
)


def _stack(compose_file: str) -> dict[str, dict]:
    """
    A compose file, with variables left unresolved
    """
    return yaml.safe_load((PROJECT / compose_file).read_text())


def _services(compose_file: str) -> dict[str, dict]:
    """
    Services of a compose file
    """
    return _stack(compose_file)["services"]


def _names_on_the_host(compose_file: str) -> set[str]:
    """
    Names of the project and of its containers, images, and volumes. Compose
    derives the ones that the file leaves out
    """
    stack = _stack(compose_file)
    project = stack.get("name", (PROJECT / compose_file).parent.name)
    services = stack["services"].items()
    return {
        project,
        *(service["container_name"] for _, service in services),
        *(
            service.get("image",
                        f"{project}-{name}")
            for name, service in services
            if "build" in service
        ),
        *(
            (volume or {}).get("name",
                               f"{project}_{name}")
            for name, volume in stack["volumes"].items()
        ),
    }


def _published_ports(compose_file: str) -> list[str]:
    """
    Every entry under ports in a compose file
    """
    return [
        port for service in _services(compose_file).values()
        for port in service.get("ports", [])
    ]


def _written() -> set[Path]:
    """
    Directories in a backend container that the backend writes to: models,
    MLflow's history, and GeoIP databases
    """
    fields = Settings.model_fields
    store = make_url(fields["mlflow_tracking_uri"].default).database
    return {
        Path("/app",
             fields["model_dir"].default),
        Path("/app",
             store).parent,
        Path("/app",
             fields["geoip_download_dir"].default),
    }


def _env_example(heading: str | None = None) -> dict[str, str]:
    """
    Variables in .env.example, optionally only those under one heading
    """
    text = (PROJECT / ".env.example").read_text()
    if heading is not None:
        text = text.split(heading, 1)[1].split("\n\n", 1)[0]
    return dict(re.findall(r"^([A-Z_]+)=(.*)$", text, re.MULTILINE))


def _attributes_of_settings() -> set[str]:
    """
    Names the application code looks up on the settings object
    """
    return {
        node.attr
        for package in ("app", "cli", "ml")
        for path in (BACKEND / package).rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text()))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
        and node.value.id == "settings"
    }


@pytest.mark.parametrize("setting", Settings.model_fields)
def test_every_setting_is_read_by_some_code(setting: str) -> None:
    """
    A setting nobody reads is a promise the program does not keep
    """
    name = "ensemble_weights" if setting.startswith("ensemble_weight_") else setting

    assert name in _attributes_of_settings()


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_tuning_settings_reach_the_backend(compose_file: str) -> None:
    """
    Every documented tuning variable is passed on, with the default of config.py
    """
    environment = _services(compose_file)["backend"]["environment"]
    documented = _env_example(TUNING_HEADING)

    assert {"RAW_QUEUE_SIZE", "ENSEMBLE_WEIGHT_AE"} <= documented.keys()
    for variable, value in documented.items():
        default = Settings.model_fields[variable.lower()].default
        assert type(default)(value) == default, variable
        assert environment[variable] == f"${{{variable}:-{value}}}"


@pytest.mark.parametrize("variable", ["LOG_LEVEL", "ALLOWED_ORIGINS"])
@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_optional_setting_reaches_the_backend(
    compose_file: str,
    variable: str,
) -> None:
    """
    A value from .env applies in both stacks, and the default of config.py
    without one
    """
    environment = _services(compose_file)["backend"]["environment"]
    default = Settings.model_fields[variable.lower()].default

    assert environment[variable] == f"${{{variable}:-{default}}}"
    assert _env_example()[variable] == default


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_is_healthy_only_when_it_is_ready(compose_file: str) -> None:
    """
    The healthcheck asks /ready, which fails without Redis or the database. It
    keeps the answer, so docker inspect can say which of them is missing, and
    waits for it longer than the backend waits for the database
    """
    healthcheck = _services(compose_file)["backend"]["healthcheck"]
    patience = float(healthcheck["timeout"].removesuffix("s"))

    assert healthcheck["test"][-1].endswith("/ready")
    assert "--fail-with-body" in healthcheck["test"]
    assert patience > DATABASE_CHECK_SECONDS + CLOSING_SECONDS


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_has_time_to_finish(compose_file: str) -> None:
    """
    It works off the lines in its queues when it is stopped, and stores the
    attacks among them. Docker kills it after ten seconds if nothing is set,
    which is too soon during a flood
    """
    patience = _services(compose_file)["backend"]["stop_grace_period"]

    assert float(patience.removesuffix("s")) >= SECONDS_FOR_A_FULL_QUEUE


def test_image_has_the_healthcheck_of_the_stack() -> None:
    """
    It applies wherever the image runs without the compose file
    """
    image = (PROJECT / "infra/docker/fastapi.prod.dockerfile").read_text()
    [_, *command] = _services("compose.yml")["backend"]["healthcheck"]["test"]

    assert f"CMD {' '.join(command)} || exit 1\n" in image


def test_every_deadline_ends_before_the_caller_gives_up() -> None:
    """
    Otherwise the caller would get an error of the proxy, or none at all, and
    not the reason. The driver takes a moment to say goodbye to a server that
    does not answer
    """
    proxy = (PROJECT / "infra/nginx/vigil.conf").read_text()
    client = (PROJECT / "frontend/src/core/api/api.config.ts").read_text()
    api = proxy[proxy.index("location /api/"):]
    nginx_seconds = re.search(r"proxy_read_timeout (\d+)s;", api)
    dashboard_ms = re.search(r"timeout: (\d+),", client)
    assert nginx_seconds is not None and dashboard_ms is not None

    longest = DATABASE_REQUEST_SECONDS + CLOSING_SECONDS
    assert longest < int(dashboard_ms[1]) / 1000 < int(nginx_seconds[1])


def _is_served(host: str, allowed_origins: str) -> bool:
    """
    Whether the proxy answers to a name. The rules in its map are regular
    expressions that Python reads like nginx does
    """
    conf = (PROJECT / "infra/nginx/vigil.conf").read_text()
    names = re.search(r'map "(.+)" \$is_foreign_name \{\n(.+?)\n\}', conf, re.DOTALL)
    assert names is not None
    assert "if ($is_foreign_name) {\n        return 421" in conf
    assert re.search(r"default +1;", names[2])

    text = names[1].replace("$host", host)
    text = text.replace("${ALLOWED_ORIGINS}", allowed_origins)
    known = re.findall(r'"~(\*?)(.+)" +0;', names[2])
    assert len(known) == 2
    flags = {"": re.NOFLAG, "*": re.IGNORECASE}
    return any(re.search(rule, text, flags[mark]) for mark, rule in known)


@pytest.mark.parametrize(
    ("allowed_origins",
     "names"),
    [
        ("",
         []),
        ("https://vigil.example.com",
         ["vigil.example.com"]),
        ("https://vigil.example.com:8443",
         ["vigil.example.com"]),
        (
            "https://vigil.example.com, http://soc.example.net",
            ["vigil.example.com",
             "soc.example.net"]
        ),
        (
            "https://vigil.example.com,http://vigil-frontend",
            ["vigil.example.com",
             "vigil-frontend"]
        ),
        ("https://vigil.example.com/",
         ["vigil.example.com"]),
        ("https://Vigil.Example.com:8443/",
         ["vigil.example.com"]),
    ],
)
def test_proxy_only_answers_to_names_it_knows(
    allowed_origins: str,
    names: list[str],
) -> None:
    """
    A site whose name leads to this machine would otherwise get the API key
    lent like the dashboard. An address that was copied from a browser ends
    with a slash
    """
    for name in ("localhost", "127.0.0.1", "[::1]", *names):
        assert _is_served(name, allowed_origins), name

    strangers = {
        "evil.example",
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "127x0y0z1",
        "vigil.example.com.evil.example",
        "xvigil.example.com",
        "vigilxexample.com",
        "vigil.example.co",
        "vigil",
        "example.com",
        "vigil.example.com",
        "soc.example.net",
        "vigil-frontend",
    }
    for name in strangers - {*names}:
        assert not _is_served(name, allowed_origins), name


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_dashboard_proxy_knows_its_other_names(compose_file: str) -> None:
    """
    One variable is enough for the proxy and for the backend, which decides
    about the live alerts
    """
    services = _services(compose_file)

    assert (
        services["frontend"]["environment"]["ALLOWED_ORIGINS"] == services["backend"]
        ["environment"]["ALLOWED_ORIGINS"]
    )


def test_nginx_template_gets_all_of_its_variables() -> None:
    """
    The image fills in what its filter matches, and leaves the variables of
    nginx itself alone
    """
    conf = (PROJECT / "infra/nginx/vigil.conf").read_text()
    image = (PROJECT / "infra/docker/vite.prod.dockerfile").read_text()
    setting = re.search(r"(?m)^ENV NGINX_ENVSUBST_FILTER=(.+)$", image)
    assert setting is not None
    is_filled_in = re.compile(setting[1]).search
    environment = _services("compose.yml")["frontend"]["environment"]
    variables = {*re.findall(r"\$\{(\w+)\}", conf)}

    assert variables == environment.keys()
    assert all(map(is_filled_in, variables))
    assert not any(map(is_filled_in, re.findall(r"\$(\w+)", conf)))


def test_redis_and_the_backend_share_a_password() -> None:
    """
    redis.conf keeps protected mode on, so clients on the network need a password
    """
    services = _services("compose.yml")
    redis = services["redis"]

    assert "protected-mode yes" in (PROJECT / "infra/redis/redis.conf").read_text()
    assert redis["command"][-2 :] == [
        "--requirepass",
        "${REDIS_PASSWORD:?REDIS_PASSWORD required}",
    ]
    assert services["backend"]["environment"]["REDIS_URL"] == (
        "redis://:${REDIS_PASSWORD}@redis:6379"
    )
    assert "REDIS_PASSWORD" in _env_example()


def test_production_stack_mounts_nothing_from_this_directory() -> None:
    """
    The Docker host can be another machine. In place of a file that it does not
    have, it would mount an empty directory
    """
    services = _services("compose.yml")
    mounts = [
        mount for service in services.values() for mount in service.get("volumes", [])
    ]
    redis = services["redis"]
    image = (PROJECT / redis["build"]["dockerfile"]).read_text()

    assert [mount for mount in mounts if mount.startswith(".")] == []
    assert f"COPY infra/redis/redis.conf {redis['command'][1]}\n" in image


def test_redis_healthcheck_takes_the_path_the_backend_takes() -> None:
    """
    A ping over loopback, or one that ignores the reply, hides a refused client
    """
    redis = _services("compose.yml")["redis"]
    check = redis["healthcheck"]["test"][-1]

    assert "-h redis" in check
    assert "PONG" in check
    assert redis["environment"]["REDISCLI_AUTH"] == "${REDIS_PASSWORD}"


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_dashboard_proxy_has_the_backend_api_key(compose_file: str) -> None:
    """
    The dashboard works because its proxy knows the key the backend expects
    """
    services = _services(compose_file)

    assert (
        services["frontend"]["environment"]["API_KEY"] == services["backend"]
        ["environment"]["API_KEY"]
    )


@pytest.mark.parametrize("compose_file", ALL_COMPOSE_FILES)
def test_ports_are_published_on_loopback_only(compose_file: str) -> None:
    """
    Docker opens a port without an address to the whole network, past the
    firewall of the host
    """
    ports = _published_ports(compose_file)

    assert ports
    assert [port for port in ports if not port.startswith("127.0.0.1:")] == []


@pytest.mark.parametrize("compose_file", ALL_COMPOSE_FILES)
def test_every_host_port_can_be_changed(compose_file: str) -> None:
    """
    A port that is taken on the host gets another number in .env, and
    .env.example has the variable with its default
    """
    for port in _published_ports(compose_file):
        published = re.fullmatch(r"127\.0\.0\.1:\$\{(\w+):-(\d+)\}:\d+", port)
        assert published is not None, port
        variable, default = published.groups()
        assert _env_example()[variable] == default


def test_simulator_knows_the_default_port() -> None:
    """
    Without --target, simulate.py sends to the port the stack has by default
    """
    simulator = (PROJECT / "dev-log/simulate.py").read_text()
    port = _env_example()["DEVLOG_HOST_PORT"]

    assert f'DEFAULT_TARGET = "http://localhost:{port}"' in simulator


def test_stacks_do_not_share_names() -> None:
    """
    Compose only builds an image if there is none of that name. With the names
    of the dev stack, production would start its images and serve no dashboard
    """
    production, development = map(_names_on_the_host, COMPOSE_FILES)

    assert production & development == set()
    assert [name for name in production | development if "$" in name] == []


def test_production_stack_brings_everything_it_needs() -> None:
    """
    Nothing has to exist on the host before the first start
    """
    stack = yaml.safe_load((PROJECT / "compose.yml").read_text())

    for kind in ("networks", "volumes"):
        for name, definition in stack[kind].items():
            assert "external" not in (definition or {}), name


def test_required_variables_are_documented() -> None:
    """
    The production steps name every variable Compose refuses to start without
    """
    compose = (PROJECT / "compose.yml").read_text()
    guide = (PROJECT / "learn/03-IMPLEMENTATION.md").read_text()
    required = {*re.findall(r"\$\{([A-Z_]+):\?", compose)}

    assert {"API_KEY", "NGINX_LOG_DIR"} <= required
    assert {*re.findall(r"^export ([A-Z_]+)=", guide, re.MULTILINE)} == required
    assert required <= _env_example().keys()


def test_every_documented_variable_is_used() -> None:
    """
    A container gets nothing from .env that its compose file does not pass on,
    so a variable that is in none of them would have no effect
    """
    compose = "\n".join((PROJECT / name).read_text() for name in ALL_COMPOSE_FILES)
    used = {*re.findall(r"\$\{([A-Z_]+)", compose)}

    assert _env_example().keys() - used == set()


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_backend_knows_every_variable_it_gets(compose_file: str) -> None:
    """
    The backend ignores a variable that is no setting without a word
    """
    environment = _services(compose_file)["backend"]["environment"]
    settings = {name.upper() for name in Settings.model_fields}

    assert environment.keys() - settings <= {"SKIP_AUTO_TRAIN"}


@pytest.mark.parametrize("image", ["dev", "prod"])
def test_mlflow_reports_to_nobody_from_a_container(image: str) -> None:
    """
    Its own commands, such as the download of rejected models, do not run
    through the code that turns the reports off
    """
    dockerfile = PROJECT / f"infra/docker/fastapi.{image}.dockerfile"
    runtime = dockerfile.read_text().rpartition("\nFROM ")[2]

    assert re.search(r"^(ENV)? +MLFLOW_DISABLE_TELEMETRY=true\b", runtime, re.MULTILINE)


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_training_can_be_skipped(compose_file: str) -> None:
    """
    SKIP_AUTO_TRAIN from .env reaches the entrypoint in both stacks
    """
    environment = _services(compose_file)["backend"]["environment"]

    assert environment["SKIP_AUTO_TRAIN"] == "${SKIP_AUTO_TRAIN:-false}"


@pytest.mark.parametrize("compose_file", COMPOSE_FILES)
def test_locations_need_no_account(compose_file: str) -> None:
    """
    No stack asks for a MaxMind account, or starts anything that has one
    """
    compose = (PROJECT / compose_file).read_text()

    assert re.findall(r"\$\{GEOIP_[A-Z_]+:\?", compose) == []
    for name, service in _services(compose_file).items():
        if "GEOIP_ACCOUNT_ID" in str(service):
            assert service["profiles"], name


def test_maxmind_updater_works_for_the_backend() -> None:
    """
    With the profile that the guides name, both databases arrive in the
    directory where the backend looks for them, on a volume of the stack
    """
    stack = _stack("compose.yml")
    updater, backend = stack["services"]["geoip-updater"], stack["services"]["backend"]
    city = Path(backend["environment"]["GEOIP_DB_PATH"])
    editions = updater["environment"]["GEOIPUPDATE_EDITION_IDS"].split()
    [mount] = updater["volumes"]
    volume, _, directory = mount.partition(":")

    assert {f"{edition}.mmdb"
            for edition in editions} == {city.name,
                                         MAXMIND_ASN_FILENAME}
    assert volume in stack["volumes"]
    assert directory == MAXMIND_DIRECTORY
    assert f"{volume}:{city.parent}:ro" in backend["volumes"]
    for guide in ("README.md", ".env.example"):
        assert f"COMPOSE_PROFILES={updater['profiles'][0]}" in (PROJECT /
                                                                guide).read_text()


def test_maxmind_updater_comes_from_maxmind() -> None:
    """
    The image is the one MaxMind maintains, and stays on one major version
    """
    image = _services("compose.yml")["geoip-updater"]["image"]

    assert re.fullmatch(r"ghcr\.io/maxmind/geoipupdate:v\d+", image)


def test_readme_can_remove_the_maxmind_updater() -> None:
    """
    Without its profile, Compose neither stops nor removes a service that is
    running, unless the command names it
    """
    readme = (PROJECT / "README.md").read_text()
    [service] = re.findall(r"^docker compose rm -sf (\S+)$", readme, re.MULTILINE)

    assert _services("compose.yml")[service]["profiles"]


def test_images_do_not_contain_what_the_backend_writes() -> None:
    """
    Docker fills a new volume from the image. The first start only trains into
    an empty model volume, the history of a site begins with its own runs, and
    a database in the image would be as old as the image
    """
    ignored = (PROJECT / ".dockerignore").read_text().split()

    assert {f"backend/{directory.relative_to('/app')}/"
            for directory in _written()} <= {*ignored}


def test_images_do_not_contain_credentials() -> None:
    """
    Both files that hold settings of this machine stay out of the build
    """
    ignored = (PROJECT / ".dockerignore").read_text().split()

    assert {".env", "backend/.env"} <= {*ignored}


def test_what_the_backend_writes_outlives_its_container() -> None:
    """
    It is on volumes of the stack, because a directory of the host would belong
    to somebody else, or not exist where the stack runs. The image has their
    directories, from which Docker takes the owner of a new volume
    """
    stack = _stack("compose.yml")
    mounts = [
        mount.split(":")
        for mount in stack["services"]["backend"]["volumes"]
        if not mount.endswith(":ro")
    ]
    assert {source for source, _ in mounts} <= stack["volumes"].keys()

    writable = {Path(target) for _, target in mounts}
    assert writable == _written()

    image = (PROJECT / "infra/docker/fastapi.prod.dockerfile").read_text()
    created = re.search(r"mkdir -p (/app/.+) &&", image)
    assert created is not None
    assert writable <= {*map(Path, created[1].split())}


def test_dev_container_leaves_nothing_in_the_source_tree() -> None:
    """
    It runs as root, and Docker creates a mount point that lies inside a mounted
    directory on the host, as root too. A training on the host could not write
    its own models and runs to such a directory
    """
    mounts = [
        volume.split(":")
        for volume in _services("dev.compose.yml")["backend"]["volumes"]
    ]
    volumes = {Path(target) for source, target in mounts if "/" not in source}
    sources = {Path(target) for source, target in mounts if "/" in source}

    assert _written() <= volumes
    for path in volumes:
        assert sources.isdisjoint({path, *path.parents}), path


def test_dev_container_runs_the_code_on_the_host() -> None:
    """
    A change to any package takes effect without building the image again
    """
    pyproject = tomllib.loads((BACKEND / "pyproject.toml").read_text())
    packages = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    volumes = _services("dev.compose.yml")["backend"]["volumes"]

    for name in (*packages, "alembic", "tests"):
        assert f"./backend/{name}:/app/{name}" in volumes
        assert (BACKEND / name).is_dir()


def test_dependency_sets_in_commands_exist() -> None:
    """
    The setup recipe, the images, and the guides install extras that
    pyproject.toml defines
    """
    pyproject = tomllib.loads((BACKEND / "pyproject.toml").read_text())
    extras = pyproject["project"]["optional-dependencies"]
    assert "dependency-groups" not in pyproject

    sources = [
        PROJECT / "justfile",
        PROJECT / "README.md",
        *PROJECT.glob("infra/docker/*.dockerfile"),
        *PROJECT.glob("learn/*.md"),
    ]
    text = "\n".join(path.read_text() for path in sources)
    assert {*re.findall(r"--extra (\w+)", text)} == extras.keys()
    assert re.findall(r"--(?:all-groups|group\b.*)", text) == []


def test_recipes_only_use_what_a_container_has() -> None:
    """
    uv is not in the production image, which holds nothing but the runtime
    """
    recipes = (PROJECT / "justfile").read_text().splitlines()
    in_container = [line for line in recipes if re.search(r" exec .*backend ", line)]

    assert len(in_container) >= 5
    assert [line for line in in_container if " uv " in line] == []


def test_coverage_recipe_uses_what_setup_installs(tmp_path: Path) -> None:
    """
    The command that measures the suite works, tried on one of its files
    """
    recipes = (PROJECT / "justfile").read_text()
    command = re.search(r"\ntest-cov:\n.*? uv run (.+)", recipes)
    assert command is not None
    arguments = command[1].replace("tests/", "tests/test_parsers.py").split()

    data = tmp_path / "coverage"
    subprocess.run(
        [sys.executable,
         "-m",
         *arguments],
        cwd = BACKEND,
        env = {
            **os.environ,
            "COVERAGE_FILE": str(data),
            "PYTEST_ADDOPTS": "-p no:cacheprovider",
        },
        capture_output = True,
        check = True,
    )
    assert data.exists()


def _run_entrypoint(tmp_path: Path, **environment: str) -> tuple[str, list[str]]:
    """
    Output of the container entrypoint, and the arguments it trained with.
    A stand-in for python records them and fails when TRAINING is "fails"
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok = True)
    recorded = tmp_path / "arguments"
    python = bin_dir / "python"
    python.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" > "$RECORDED"\n[ "$TRAINING" != fails ]\n'
    )
    python.chmod(0o755)

    result = subprocess.run(
        ["sh",
         PROJECT / "infra/docker/entrypoint.sh",
         "echo",
         "backend started"],
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "RECORDED": str(recorded),
            "MODEL_DIR": str(tmp_path / "models"),
            **environment,
        },
        capture_output = True,
        text = True,
        check = True,
    )
    assert result.stdout.splitlines()[-1] == "backend started"
    arguments = recorded.read_text().splitlines() if recorded.exists() else []
    return result.stdout, arguments


def test_first_start_trains_models(tmp_path: Path) -> None:
    """
    An empty model directory is filled before the backend starts
    """
    output, arguments = _run_entrypoint(tmp_path)

    assert arguments[: 3] == ["-m", "cli.main", "train"]
    assert str(tmp_path / "models") in arguments
    assert "hybrid" in output


def test_failed_training_does_not_keep_the_backend_down(tmp_path: Path) -> None:
    """
    Without models the rules work alone
    """
    output, _ = _run_entrypoint(tmp_path, TRAINING = "fails")

    assert "rules-only" in output


def test_skipped_training_starts_with_the_rules(tmp_path: Path) -> None:
    """
    SKIP_AUTO_TRAIN leaves an empty model directory empty
    """
    output, arguments = _run_entrypoint(tmp_path, SKIP_AUTO_TRAIN = "true")

    assert arguments == []
    assert "rules-only" in output


def test_trained_models_are_kept(tmp_path: Path) -> None:
    """
    A restart does not train again
    """
    models = tmp_path / "models"
    models.mkdir()
    for name in ("ae.onnx", "rf.onnx", "if.onnx", "scaler.json", "threshold.json"):
        (models / name).touch()

    _, arguments = _run_entrypoint(tmp_path)

    assert arguments == []


class Call(NamedTuple):
    """
    A program that a recipe started
    """

    arguments: list[str]
    environment: dict[str, str]
    directory: str


@pytest.fixture
def run_recipe(tmp_path: Path) -> Callable[..., list[Call]]:
    """
    Runs a recipe in a copy of the project that has no source code, and
    returns the programs it started. Stand-ins for them write down what they
    were given
    """
    project = tmp_path / "project"
    for directory in ("backend", "frontend", "dev-log"):
        (project / directory).mkdir(parents = True)
    shutil.copy(PROJECT / "justfile", project)

    record = tmp_path / "calls"
    stand_ins = tmp_path / "bin"
    stand_ins.mkdir()
    for program in ("curl", "docker", "pnpm", "python3", "uv"):
        script = stand_ins / program
        script.write_text(
            f"#!{sys.executable}\nimport json, os, sys\n"
            "call = [sys.argv[1:], dict(os.environ), os.getcwd()]\n"
            f"with open({str(record)!r}, 'a') as record:\n"
            "    print(json.dumps(call), file = record)\n"
        )
        script.chmod(0o755)

    def run(*command: str) -> list[Call]:
        """
        Start just in the copy, and read what the stand-ins wrote down
        """
        record.unlink(missing_ok = True)
        path = f"{stand_ins}:{os.environ['PATH']}"
        subprocess.run(
            ["just",
             *command],
            cwd = project,
            env = {
                "PATH": path,
                "HOME": str(tmp_path)
            },
            capture_output = True,
            check = True,
        )
        return [Call(*json.loads(line)) for line in record.read_text().splitlines()]

    return run


@needs_just
def test_recipes_pass_arguments_on_as_they_are(
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    An argument with a space stays one argument, and one with a semicolon does
    not run a command
    """
    dump = subprocess.run(
        ["just",
         "--dump",
         "--dump-format",
         "json"],
        cwd = PROJECT,
        capture_output = True,
        check = True,
    )
    parameters = {
        name: len(recipe["parameters"])
        for name, recipe in json.loads(dump.stdout)["recipes"].items()
        if recipe["parameters"] and not recipe["private"]
    }
    assert len(parameters) > 20

    for recipe, count in parameters.items():
        calls = run_recipe(recipe, *[HOSTILE_ARGUMENT] * count)
        assert calls[-1].arguments.count(HOSTILE_ARGUMENT) == count, recipe
    assert [*tmp_path.rglob("pwned")] == []


@needs_just
@pytest.mark.parametrize(
    ("recipe",
     "last_argument"),
    [
        ("migrate",
         "head"),
        ("migrate-local",
         "head"),
        ("logs",
         "-f"),
        ("devlog-attack",
         "0.1"),
    ],
)
def test_recipes_work_without_arguments(
    recipe: str,
    last_argument: str,
    run_recipe: Callable[...,
                         list[Call]],
) -> None:
    """
    Defaults reach the command like arguments do
    """
    assert run_recipe(recipe)[-1].arguments[-1] == last_argument


@needs_just
@pytest.mark.parametrize(
    "recipe",
    ["up",
     "dev-up",
     "devlog-up",
     "devlog-down",
     "devlog-build",
     "devlog-logs"],
)
def test_compose_is_started_next_to_the_env_file(
    recipe: str,
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    Compose looks for .env in the directory it is started in
    """
    assert run_recipe(recipe)[-1].directory == str(tmp_path / "project")


@needs_just
@pytest.mark.parametrize(
    "recipe",
    ["devlog-simulate",
     "devlog-normal",
     "devlog-attack"]
)
def test_simulated_traffic_follows_the_port_of_the_stack(
    recipe: str,
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    A changed DEVLOG_HOST_PORT applies to both ends
    """
    port = _env_example()["DEVLOG_HOST_PORT"]
    assert f"http://localhost:{port}" in run_recipe(recipe)[-1].arguments

    (tmp_path / "project" / ".env").write_text("DEVLOG_HOST_PORT=40004\n")
    assert "http://localhost:40004" in run_recipe(recipe)[-1].arguments


@needs_just
@pytest.mark.parametrize("recipe", ["dev-up", "dev-start"])
def test_mount_point_of_the_frontend_belongs_to_the_user(
    recipe: str,
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    Docker would create it as root, and pnpm on the host could not install into
    it for the tests and linters
    """
    run_recipe(recipe)

    assert (tmp_path / "project/frontend/node_modules").is_dir()


def _resolve(value: str, variables: dict[str, str]) -> str:
    """
    A value from a compose file with its variables filled in
    """
    return re.sub(
        r"\$\{(\w+):-([^}]*)\}",
        lambda match: variables.get(match[1], match[2]),
        value,
    )


@needs_just
@pytest.mark.parametrize(
    "dotenv",
    [
        {},
        {
            "API_KEY": "a-real-secret",
            "POSTGRES_USER": "someone",
            "POSTGRES_PASSWORD": "s3cret",
            "POSTGRES_DB": "threats",
            "POSTGRES_HOST_PORT": "40001",
            "REDIS_HOST_PORT": "40002",
            "BACKEND_HOST_PORT": "40003",
            "MODEL_DIR": "/app/data/models",
        },
    ],
)
def test_host_recipes_use_the_dev_stack(
    dotenv: dict[str,
                 str],
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    Commands on the host get the published addresses and the credentials of
    the dev stack, and none of the paths and names that only its containers
    know
    """
    if dotenv:
        lines = "".join(f"{name}={value}\n" for name, value in dotenv.items())
        (tmp_path / "project" / ".env").write_text(lines)

    services = _services("dev.compose.yml")
    backend = services["backend"]["environment"]
    published = {
        name: _resolve(services[name]["ports"][0],
                       dotenv).rpartition(":")[0]
        for name in ("postgres", "redis", "backend")
    }
    expected = {
        "DATABASE_URL":
        _resolve(backend["DATABASE_URL"],
                 dotenv).replace("postgres:5432",
                                 published["postgres"]),
        "REDIS_URL":
        backend["REDIS_URL"].replace("redis:6379",
                                     published["redis"]),
        "API_KEY":
        _resolve(backend["API_KEY"],
                 dotenv),
        "HOST":
        published["backend"].partition(":")[0],
        "PORT":
        published["backend"].partition(":")[2],
    }
    for recipe in (
            "serve",
            "migrate-local",
            "db-current-local",
            "vigil-config",
            "vigil-train",
            "vigil-replay",
    ):
        environment = run_recipe(recipe)[-1].environment
        assert expected.items() <= environment.items(), recipe
        assert "MODEL_DIR" not in environment, recipe

    [curl, _] = sorted(run_recipe("vigil-status"), reverse = True)
    assert f"X-API-Key: {expected['API_KEY']}" in curl.arguments
    assert f"http://{published['backend']}/models/status" in curl.arguments


@needs_just
def test_other_recipes_do_not_get_the_container_settings(
    run_recipe: Callable[...,
                         list[Call]],
    tmp_path: Path,
) -> None:
    """
    Compose reads .env itself, and the tests are not configured by it
    """
    (tmp_path / "project" / ".env").write_text("MODEL_DIR=/app/data/models\n")

    for recipe in ("pytest", "mypy", "dev-up", "up"):
        assert "MODEL_DIR" not in run_recipe(recipe)[-1].environment, recipe


@needs_just
def test_nuke_removes_optional_services_too(
    run_recipe: Callable[...,
                         list[Call]],
) -> None:
    """
    They may be running although .env does not have their profile any more
    """
    profiles = {
        profile
        for service in _services("compose.yml").values()
        for profile in service.get("profiles", [])
    }
    calls = [call.arguments for call in run_recipe("--yes", "nuke")]
    [production] = [arguments for arguments in calls if "-f" not in arguments]

    assert production[-2 :] == ["down", "-v"]
    assert {
        value
        for option, value in pairwise(production)
        if option == "--profile"
    } == profiles


@needs_just
@pytest.mark.skipif(
    shutil.which("openssl") is None,
    reason = "the recipe needs openssl"
)
def test_env_recipe_generates_secrets(tmp_path: Path) -> None:
    """
    Every installation gets passwords of its own, and keeps them
    """
    for name in ("justfile", ".env.example"):
        shutil.copy(PROJECT / name, tmp_path)

    def variables() -> dict[str, str]:
        """
        Run the recipe, and read the .env that is there afterwards
        """
        subprocess.run(
            ["just",
             "--justfile",
             tmp_path / "justfile",
             "env"],
            capture_output = True,
            check = True,
        )
        text = (tmp_path / ".env").read_text()
        return dict(re.findall(r"^([A-Z_]+)=(.*)$", text, re.MULTILINE))

    created = variables()
    secrets = [created[name] for name in SECRETS]

    assert created.keys() == _env_example().keys()
    assert all(re.fullmatch(r"[0-9a-f]{64}", secret) for secret in secrets)
    assert len({*secrets}) == len(SECRETS)
    assert (tmp_path / ".env").stat().st_mode & 0o077 == 0
    assert variables() == created


def test_password_is_written_down_once() -> None:
    """
    Compose builds DATABASE_URL from the password, so a second copy in .env
    could only disagree with it
    """
    assert "DATABASE_URL" not in _env_example()


def test_nginx_recognizes_the_dashboard() -> None:
    """
    The marker the dashboard sends is the one nginx exchanges for the key
    """
    nginx = (PROJECT / "infra/nginx/vigil.conf").read_text()
    frontend = (PROJECT / "frontend/src/config.ts").read_text()
    marker = re.search(r"'X-Requested-With': '([\w-]+)'", frontend)

    assert marker is not None
    assert re.search(rf'{marker[1]}\s+"\${{API_KEY}}";', nginx)


def test_nginx_passes_on_where_a_socket_connects_to() -> None:
    """
    The backend compares the address of a page with the Host header. nginx's
    $host has no port, and the dashboard's own page would be refused
    """
    nginx = (PROJECT / "infra/nginx/vigil.conf").read_text()
    sockets = re.search(r"location /ws/ \{(.*?)\}", nginx, re.DOTALL)

    assert sockets is not None
    assert "proxy_set_header Host $http_host;" in sockets[1]
    assert "Origin" not in sockets[1]


def test_nginx_passes_on_the_name_of_the_dashboard() -> None:
    """
    The backend does not know the name that nginx has for it
    """
    nginx = (PROJECT / "infra/nginx/vigil.conf").read_text()
    requests = re.search(r"location /api/ \{(.*?)\}", nginx, re.DOTALL)

    assert requests is not None
    assert "proxy_set_header Host $host;" in requests[1]
