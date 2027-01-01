"""
©AngelaMos | 2026
test_hanging_database.py

Tests that nobody waits long for a lost database, and that everybody is told

PostgreSQL is played by a small server inside the test. It greets a client
with what the test wants and then hangs, or closes the connection. Where a
deadline is tested, it alone is set to a moment. A request that waits for
any other one takes longer than the test allows.

Tests:
  A request gives up on a connection that does not open or does not answer
  It gives up on a free connection too, while others still wait for an answer
  The visitor reads that it is the database, and the log has one line about it
  A mistake in a query is no outage
  The detailed health check answers earlier than that and logs the reason

Connects to:
  database.py - the three deadlines, is_outage and explain_outage
  exceptions.py - DatabaseUnavailable, what the visitor reads
  health_routes.py - the deadline of the health check
  conftest.py - client and strict_client
"""

import asyncio
import contextlib
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.contextvars import merge_contextvars
from structlog.testing import capture_logs

from config import CORRELATION_ID_HEADER, settings
from core.database import sessionmanager
from program.repository import ProgramRepository


URL_PROGRAMS = "/v1/programs"
URL_HEALTH_DETAILED = "/health/detailed"

A_MOMENT = 0.1
PATIENCE = 8

UNUSED_PORT = 1

ConnectTo = Callable[..., Awaitable[None]]


def message(kind: bytes, content: bytes) -> bytes:
    """
    Build a message of PostgreSQL, whose length counts itself but not the kind
    """
    return kind + struct.pack("!i", len(content) + 4) + content


def refusal(state: str, reason: str) -> bytes:
    """
    Build the message with which PostgreSQL turns a client away
    """
    return message(b"E", f"SFATAL\0C{state}\0M{reason}\0\0".encode())


WELCOME = b"".join(
    [
        message(b"R",
                struct.pack("!i",
                            0)),
        message(b"S",
                b"server_version\x0018.0\x00"),
        message(b"Z",
                b"I"),
    ]
)


def use_database_at(port: int) -> None:
    """
    Connect the app to whatever listens on a port
    """
    sessionmanager.init(
        f"postgresql+asyncpg://test:test@127.0.0.1:{port}/test?ssl=disable"
    )


@pytest.fixture
async def connect_to(strict_client: AsyncClient) -> AsyncIterator[ConnectTo]:
    """
    Connect the app to a server with a greeting, which then hangs or hangs up
    """
    servers = []

    async def start(greeting: bytes, hangs_up: bool = False) -> None:
        async def welcome(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            with contextlib.suppress(ConnectionError):
                await reader.read(1024)
                writer.write(greeting)
                if greeting or not hangs_up:
                    await reader.read(1024 if hangs_up else -1)
            writer.close()

        server = await asyncio.start_server(welcome, "127.0.0.1", 0)
        servers.append(server)
        use_database_at(server.sockets[0].getsockname()[1])

    yield start
    await sessionmanager.close()
    for server in servers:
        server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("deadline",
     "greeting"),
    [
        ("DATABASE_CONNECT_TIMEOUT_SECONDS",
         b""),
        ("DATABASE_STATEMENT_TIMEOUT_SECONDS",
         WELCOME),
    ],
    ids = ["connection",
           "statement"],
)
async def test_request_gives_up_on_a_server_that_says_nothing(
    client: AsyncClient,
    connect_to: ConnectTo,
    monkeypatch: pytest.MonkeyPatch,
    deadline: str,
    greeting: bytes,
):
    """
    nginx would give up first otherwise, and the visitor would not even get an ID
    """
    monkeypatch.setattr(f"core.database.{deadline}", A_MOMENT)
    await connect_to(greeting)

    async with asyncio.timeout(PATIENCE):
        response = await client.get(URL_PROGRAMS)

    assert response.status_code == 503


@pytest.mark.asyncio
async def test_request_gives_up_if_no_connection_gets_free(
    client: AsyncClient,
    connect_to: ConnectTo,
    monkeypatch: pytest.MonkeyPatch,
):
    """
    It does not wait until the one before it has given up on the server
    """
    monkeypatch.setattr("core.database.DATABASE_POOL_TIMEOUT_SECONDS", A_MOMENT)
    monkeypatch.setattr(settings, "DB_POOL_SIZE", 1)
    monkeypatch.setattr(settings, "DB_MAX_OVERFLOW", 0)
    await connect_to(WELCOME)

    requests = [asyncio.create_task(client.get(URL_PROGRAMS)) for _ in range(2)]
    done, waiting = await asyncio.wait(
        requests,
        timeout = PATIENCE,
        return_when = asyncio.FIRST_COMPLETED,
    )

    assert [request.result().status_code for request in done] == [503]
    assert len(waiting) == 1
    for request in waiting:
        request.cancel()
    await asyncio.wait(waiting)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("greeting",
     "reason"),
    [
        (None,
         "Connect call failed"),
        (b"",
         "connection was closed in the middle of operation"),
        (
            refusal("57P03",
                    "the database system is starting up"),
            "the database system is starting up"
        ),
        (
            refusal("53300",
                    "sorry, too many clients already"),
            "sorry, too many clients already"
        ),
        (
            refusal("28P01",
                    'password authentication failed for user "test"'),
            'password authentication failed for user "test"'
        ),
        (WELCOME,
         "connection was closed in the middle of operation"),
    ],
    ids = [
        "gone",
        "gone behind a proxy",
        "starting",
        "full",
        "with another password",
        "restarted"
    ],
)
async def test_visitor_reads_that_the_database_does_not_answer(
    client: AsyncClient,
    connect_to: ConnectTo,
    greeting: bytes | None,
    reason: str,
):
    """
    Nobody looks for a mistake of their own, and the log of an outage can still be read
    """
    if greeting is None:
        use_database_at(UNUSED_PORT)
    else:
        await connect_to(greeting, hangs_up = True)

    with capture_logs(processors = [merge_contextvars]) as lines:
        response = await client.get(URL_PROGRAMS)

    assert response.status_code == 503
    assert response.json() == {
        "detail": "The database does not answer, please try again later",
        "type": "DatabaseUnavailable",
    }
    assert [line["event"] for line in lines] == ["database_unavailable"]
    assert reason in lines[0]["reason"]
    assert "exc_info" not in lines[0]
    assert lines[0]["correlation_id"] == response.headers[CORRELATION_ID_HEADER]


@pytest.mark.asyncio
async def test_mistake_in_a_query_is_not_called_an_outage(
    strict_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
):
    """
    Trying again later would not help, and somebody has to repair it
    """
    async def ask_for_nonsense(session: AsyncSession, **_: Any) -> None:
        await session.execute(text("SELECT nothing FROM nowhere"))

    monkeypatch.setattr(ProgramRepository, "get_public_programs", ask_for_nonsense)

    response = await strict_client.get(URL_PROGRAMS)

    assert response.status_code == 500


@pytest.mark.asyncio
async def test_health_check_answers_although_the_database_does_not(
    client: AsyncClient,
    connect_to: ConnectTo,
    monkeypatch: pytest.MonkeyPatch,
):
    """
    A monitor that gets no answer cannot tell which part of the platform has failed
    """
    monkeypatch.setattr("core.health_routes.HEALTH_CHECK_TIMEOUT_SECONDS", A_MOMENT)
    await connect_to(WELCOME)

    with capture_logs() as lines:
        async with asyncio.timeout(PATIENCE):
            response = await client.get(URL_HEALTH_DETAILED)

    assert response.status_code == 200
    assert response.json()["database"] == "unhealthy"
    assert [line["component"] for line in lines] == ["database"]
    assert [line["reason"] for line in lines] == ["TimeoutError"]
