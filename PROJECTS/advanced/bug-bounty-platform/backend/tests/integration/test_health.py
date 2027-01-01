"""
©AngelaMos | 2026
test_health.py

Tests for the two health checks

Redis is played by a small server inside the test. It greets the client
like Redis and then gives one reply to every command, or none at all. The
check has to answer within a few seconds all the same.

Tests:
  /health needs no database, and no test gives it a Redis that is away
  The detailed check answers with 200 even if the database is missing
  A Redis that refuses the password or stays silent makes it degraded

Connects to:
  health_routes.py - the routes under test
  database.py, config.py - get an engine and a REDIS_URL for the test
  conftest.py - client
"""

import asyncio
from collections.abc import AsyncIterator

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine

from config import settings, REDIS_TIMEOUT_SECONDS
from core.database import sessionmanager


URL_HEALTH = "/health"
URL_HEALTH_DETAILED = "/health/detailed"

REDIS_GREETING = b"%1\r\n+proto\r\n:3\r\n"
REDIS_REPLIES = [
    pytest.param(b"+PONG\r\n",
                 "healthy",
                 "healthy",
                 id = "answers"),
    pytest.param(
        b"-NOAUTH Authentication required.\r\n",
        "unhealthy",
        "degraded",
        id = "wants another password"
    ),
    pytest.param(b"",
                 "unhealthy",
                 "degraded",
                 id = "says nothing"),
]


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
async def redis_url(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[str]:
    """
    Address of a server that greets like Redis and has one reply for all other commands
    """
    async def answer(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """
        Greet the client, and give every other command the reply of the test
        """
        while commands := await reader.read(1024):
            for command in commands.split(b"*")[1 :]:
                writer.write(REDIS_GREETING if b"HELLO" in command else request.param)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(settings, "REDIS_URL", f"redis://127.0.0.1:{port}")
    yield settings.REDIS_URL
    server.close()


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
@pytest.mark.parametrize(
    ("redis_url",
     "redis",
     "overall"),
    REDIS_REPLIES,
    indirect = ["redis_url"],
)
async def test_detailed_check_covers_a_configured_redis(
    client: AsyncClient,
    database: None,
    redis_url: str,
    redis: str,
    overall: str,
):
    """
    Without Redis each worker counts requests alone, so the limits are higher than set
    """
    async with asyncio.timeout(3 * REDIS_TIMEOUT_SECONDS):
        response = await client.get(URL_HEALTH_DETAILED)

    health = response.json()
    assert health["database"] == "healthy"
    assert health["redis"] == redis
    assert health["status"] == overall
