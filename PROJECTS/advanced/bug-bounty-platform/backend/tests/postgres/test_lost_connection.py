"""
©AngelaMos | 2026
test_lost_connection.py

Test for a connection that PostgreSQL ends while a request still needs it

It ends between two steps of a sign-up, as in a restart. The app has noticed
that before the next step, so the driver refuses it with an error that has
no code of PostgreSQL. A test with a server that hangs up in the middle of a
statement is in test_hanging_database.py.

Tests:
  The visitor reads that it is the database, up to the COMMIT
  The log has the reason, but neither the address nor the hash of the password

Connects to:
  database.py - is_outage and explain_outage
  logging.py - reason_of leaves the statement and its values out
  user/service.py - the steps of a sign-up
  conftest.py, postgres/conftest.py - client, app and connection on PostgreSQL
"""

import asyncio
from pkgutil import resolve_name
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncConnection
from structlog.testing import capture_logs

from core.database import sessionmanager


URL_USERS = "/v1/users"

EMAIL = "private@example.com"
HASH_PREFIX = "$argon2"

PATIENCE = 30

END_ALL_OTHERS = text(
    """
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity
    WHERE datname = current_database() AND pid <> pg_backend_pid()
    """
)


@pytest.fixture
def is_noticed(app_database: None) -> asyncio.Event:
    """
    Event that is set as soon as the app knows that a connection of it has ended
    """
    noticed = asyncio.Event()

    @event.listens_for(vars(sessionmanager)["_async_engine"].sync_engine, "connect")
    def listen(connection: Any, _: Any) -> None:
        connection.driver_connection.add_termination_listener(lambda _: noticed.set())

    return noticed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "step",
    ["user.service.hash_password",
     "user.service.UserService.create_user"],
    ids = ["before the INSERT",
           "before the COMMIT"],
)
async def test_sign_up_without_a_connection_is_an_outage_and_stays_private(
    client: AsyncClient,
    connection: AsyncConnection,
    is_noticed: asyncio.Event,
    monkeypatch: pytest.MonkeyPatch,
    step: str,
):
    """
    SQLAlchemy adds what it could not store to its message, and the log outlives it
    """
    take_step = resolve_name(step)

    async def take_step_and_lose_the_connection(*args: Any) -> Any:
        result = await take_step(*args)
        await connection.execute(END_ALL_OTHERS)
        async with asyncio.timeout(PATIENCE):
            await is_noticed.wait()
        return result

    monkeypatch.setattr(step, take_step_and_lose_the_connection)

    with capture_logs() as lines:
        response = await client.post(
            URL_USERS,
            json = {
                "email": EMAIL,
                "password": "ValidPass123"
            },
        )

    assert response.status_code == 503
    assert response.json()["type"] == "DatabaseUnavailable"
    assert [line["event"] for line in lines] == ["database_unavailable"]
    assert "connection is closed" in lines[0]["reason"]
    assert EMAIL not in str(lines)
    assert HASH_PREFIX not in str(lines)
