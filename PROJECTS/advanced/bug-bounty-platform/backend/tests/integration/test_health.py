"""
©AngelaMos | 2026
test_health.py

Tests for the two health checks

Redis is played by a small server inside the test. It answers, refuses
the password or falls asleep, or there is nothing at its address. The
check has to answer within a few seconds all the same.

Tests:
  /health needs no database, and no test gives it a Redis that is away
  The detailed check answers with 200 even if the database is missing
  A Redis that cannot be used makes it degraded, and the log has the reason
  Both are asked at the same time

Connects to:
  health_routes.py - the routes under test
  database.py, config.py - get an engine and a REDIS_URL for the test
  redis_server.py - the Redis of the tests
  conftest.py - client
"""

import asyncio
from collections.abc import AsyncIterator, Iterator

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine
from structlog.testing import capture_logs

from config import settings, REDIS_TIMEOUT_SECONDS
from core.database import sessionmanager
from ..redis_server import RedisServer


URL_HEALTH = "/health"
URL_HEALTH_DETAILED = "/health/detailed"

UNUSED_PORT = 1


@pytest.fixture
async def database(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    """
    Database of its own for the check, which commits what the other tests roll back
    """
    engine = create_async_engine("sqlite+aiosqlite://")
    monkeypatch.setattr(sessionmanager, "_async_engine", engine)
    yield
    await engine.dispose()


@pytest.fixture
def redis_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[RedisServer]:
    """
    Redis that the settings name
    """
    with RedisServer() as server:
        monkeypatch.setattr(settings, "REDIS_URL", f"redis://127.0.0.1:{server.port}")
        yield server


@pytest.mark.asyncio
async def test_basic_check_needs_nothing_but_the_app(client: AsyncClient):
    """
    It says that the app is running, which is all the check of the container asks
    """
    response = await client.get(URL_HEALTH)

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "environment": settings.ENVIRONMENT.value,
        "version": settings.APP_VERSION,
    }


@pytest.mark.asyncio
async def test_detailed_check_reaches_the_database(client: AsyncClient, database: None):
    """
    Without a configured Redis the database is all there is to check
    """
    response = await client.get(URL_HEALTH_DETAILED)

    health = response.json()
    assert health["status"] == "healthy"
    assert health["database"] == "healthy"
    assert health["redis"] is None


@pytest.mark.asyncio
async def test_detailed_check_notices_a_missing_database(client: AsyncClient):
    """
    The answer still arrives, and it says what is wrong
    """
    response = await client.get(URL_HEALTH_DETAILED)

    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["database"] == "unhealthy"


@pytest.mark.asyncio
async def test_detailed_check_reaches_a_configured_redis(
    client: AsyncClient,
    database: None,
    redis_server: RedisServer,
):
    """
    All is well, and there is nothing to say about it in the log
    """
    with capture_logs() as lines:
        response = await client.get(URL_HEALTH_DETAILED)

    health = response.json()
    assert health["status"] == "healthy"
    assert health["redis"] == "healthy"
    assert not lines


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("trouble",
     "reason"),
    [
        ("refuses",
         "AuthenticationError: Authentication required."),
        ("sleeps",
         "TimeoutError: Timeout reading from "),
        ("is gone",
         f" connecting to 127.0.0.1:{UNUSED_PORT}."),
    ],
)
async def test_detailed_check_says_why_redis_cannot_be_used(
    client: AsyncClient,
    database: None,
    redis_server: RedisServer,
    monkeypatch: pytest.MonkeyPatch,
    trouble: str,
    reason: str,
):
    """
    Everybody can read that it is unhealthy, and whoever has the log can repair it

    Without Redis each worker counts requests alone, so the limits are higher than set
    """
    if trouble == "refuses":
        redis_server.refusals["PING"] = "NOAUTH Authentication required."
    elif trouble == "sleeps":
        redis_server.is_awake.clear()
    else:
        monkeypatch.setattr(settings, "REDIS_URL", f"redis://127.0.0.1:{UNUSED_PORT}")

    with capture_logs() as lines:
        async with asyncio.timeout(3 * REDIS_TIMEOUT_SECONDS):
            response = await client.get(URL_HEALTH_DETAILED)

    health = response.json()
    assert health["database"] == "healthy"
    assert health["redis"] == "unhealthy"
    assert health["status"] == "degraded"
    assert [line["component"] for line in lines] == ["redis"]
    assert reason in lines[0]["reason"]


@pytest.mark.asyncio
async def test_detailed_check_asks_both_at_the_same_time(
    client: AsyncClient,
    redis_server: RedisServer,
    monkeypatch: pytest.MonkeyPatch,
):
    """
    A monitor would lose its patience if it had to wait for one after the other
    """
    both = asyncio.Barrier(2)

    async def meet_the_other() -> None:
        await both.wait()

    monkeypatch.setattr("core.health_routes.ask_database", meet_the_other)
    monkeypatch.setattr("core.health_routes.ask_redis", meet_the_other)

    response = await client.get(URL_HEALTH_DETAILED)

    assert response.json()["status"] == "healthy"
