"""
©AngelaMos | 2026
conftest.py

Shared pytest fixtures for an installation of its own per
test, an in-memory SQLite database, and an HTTPX async client

scratch_installation runs every test in an empty directory,
with the default settings and with a database, a Redis, and a
DB-IP address that nothing else uses. Trained models, MLflow
runs, GeoIP databases, and the .env file are found relative
to the working directory. No test can therefore overwrite the
models of the project, write to a database somebody has
configured, or download from DB-IP, and no result depends on
the environment. MLflow may not report the test runs to its
makers, which has to be settled before a test module imports
it. mute_redis puts a server at the Redis address
that never answers, and dbip_server one at the DB-IP address
that has databases to download. db_engine creates a
StaticPool aiosqlite engine with all tables via
SQLModel.metadata.create_all. db_session yields an
AsyncSession bound to the shared engine. db_client builds
a full HTTPX AsyncClient with ASGITransport wrapping the
FastAPI app, whose Database is on the same engine, and whose
Redis is redis_server, which a test can take away.
default_loggers undoes the
logging setup of create_app after every test. isolated_mlflow
sends the runs of a test to a store that all tests share

Connects to:
  app/config          - Settings defaults, settings
  app/factory         - create_app for ASGI transport
  app/core/database   - Database for db_client
  app/core/log_config - PACKAGE_LOGGERS
  app/core/
    redis_manager     - timeout and pause for mute_redis
    enrichment/dbip   - DOWNLOAD_URL, which no test may use
  tests/dbip_server   - DbIpServer
"""

import asyncio
import logging
import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import fakeredis
import fakeredis.aioredis
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import SQLModel

from app.config import Settings, settings
from app.core import redis_manager as redis_manager_module
from app.core.database import Database
from app.core.enrichment import dbip as dbip_module
from app.core.log_config import PACKAGE_LOGGERS
from app.factory import create_app
from tests.dbip_server import DOWNLOAD_PATH, DbIpServer


os.environ["MLFLOW_DISABLE_TELEMETRY"] = "true"

SCRATCH_SETTINGS = {
    "database_url": "sqlite+aiosqlite:///vigil.db",
    "redis_url": "redis://127.0.0.1:1",
    "nginx_log_path": "nginx/access.log",
    "geoip_db_path": "GeoLite2-City.mmdb",
}


@pytest.fixture(autouse = True)
def scratch_installation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Give each test an empty working directory and settings that lead nowhere
    else, whatever the environment says. A proxy would answer for the servers
    that the tests start on loopback
    """
    monkeypatch.chdir(tmp_path)
    for name in [name for name in os.environ if name.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    for name, field in Settings.model_fields.items():
        value = SCRATCH_SETTINGS.get(name, field.default)
        monkeypatch.setattr(settings, name, value)
    monkeypatch.setattr(
        dbip_module,
        "DOWNLOAD_URL",
        f"http://127.0.0.1:1{DOWNLOAD_PATH}"
    )


@pytest.fixture
async def dbip_server(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[DbIpServer]:
    """
    A server at the address of DB-IP that has both databases
    """
    dbip = DbIpServer()
    async with await asyncio.start_server(dbip.answer, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}{DOWNLOAD_PATH}"
        monkeypatch.setattr(dbip_module, "DOWNLOAD_URL", url)
        yield dbip


@pytest.fixture(autouse = True)
def default_loggers() -> Iterator[None]:
    """
    Keep one test's logging setup, and its captured stdout, out of the next
    """
    yield
    for name in PACKAGE_LOGGERS:
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.setLevel(logging.NOTSET)
        logger.propagate = True


@pytest.fixture
async def mute_redis(
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[list[asyncio.StreamWriter]]:
    """
    A server at REDIS_URL that accepts connections and never answers. Yields
    the connections it got. Clients give up on it sooner than in production,
    and leave it alone for longer than any test takes
    """
    monkeypatch.setattr(redis_manager_module, "REDIS_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(redis_manager_module, "REDIS_RETRY_SECONDS", 3600)
    connections: list[asyncio.StreamWriter] = []

    async def accept(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """
        Note the connection, and read from it without ever answering
        """
        connections.append(writer)
        await reader.read()

    async with await asyncio.start_server(accept, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(settings, "redis_url", f"redis://127.0.0.1:{port}")
        yield connections
        for connection in connections:
            connection.close()


@pytest.fixture(scope = "session")
def mlflow_uri(tmp_path_factory: pytest.TempPathFactory) -> str:
    """
    One tracking store shared by every test that logs a run, because setting
    one up takes seconds. A run with the default settings has created it
    """
    from ml.experiment import VigilExperiment

    installation = tmp_path_factory.mktemp("mlflow")
    default_uri = Settings.model_fields["mlflow_tracking_uri"].default
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(installation)
        with VigilExperiment("first", tracking_uri = default_uri) as experiment:
            experiment.log_artifact(__file__)
    return f"sqlite:///{installation / make_url(default_uri).database}"


@pytest.fixture
def isolated_mlflow(mlflow_uri: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """
    Log runs to the shared tracking store
    """
    monkeypatch.setattr(settings, "mlflow_tracking_uri", mlflow_uri)
    return mlflow_uri


@pytest.fixture
async def db_engine():
    """
    In-memory SQLite engine shared across all sessions via StaticPool
    """
    from app.models.threat_event import ThreatEvent  # noqa: F401

    engine = create_async_engine(
        "sqlite+aiosqlite://",
        connect_args = {"check_same_thread": False},
        poolclass = StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
async def db_session(db_engine) -> AsyncIterator[AsyncSession]:
    """
    Async session bound to the shared in-memory DB
    """
    factory = async_sessionmaker(
        db_engine,
        class_ = AsyncSession,
        expire_on_commit = False,
    )
    async with factory() as session:
        yield session


@pytest.fixture
def redis_server(monkeypatch: pytest.MonkeyPatch) -> fakeredis.FakeServer:
    """
    A Redis in memory that the application is connected to
    """
    server = fakeredis.FakeServer()
    client = fakeredis.aioredis.FakeRedis(server = server, decode_responses = True)
    monkeypatch.setattr(redis_manager_module.redis_manager, "_client", client)
    return server


@pytest.fixture
async def db_client(
    db_engine,
    redis_server: fakeredis.FakeServer,
) -> AsyncIterator[AsyncClient]:
    """
    HTTPX async client for an application with a database and a Redis that work
    """
    assert redis_server.connected
    test_app = create_app()
    test_app.state.database = Database(db_engine)

    transport = ASGITransport(app = test_app)
    async with AsyncClient(
            transport = transport,
            base_url = "http://localhost",
    ) as client:
        yield client
