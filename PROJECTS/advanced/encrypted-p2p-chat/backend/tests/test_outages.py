"""
©AngelaMos | 2026
test_outages.py

Tests for what somebody is told while a database is away

One database at a time hangs or is gone, and the real drivers have to notice it.
The others go on working. No test looks at how long something took. An answer that
never came would end the test instead. A server at TEST_POSTGRES_URL is needed
where a query has begun before PostgreSQL hangs.

Tests:
  Every route that needs a database says that one is away, and the log says which
  All that one request asks has a single limit, and sending the answer has none
  Only what a driver raises because a database is away counts as an outage
  /health names the database that is away, and asks all of them at the same time
  Nobody waits long for a free connection to PostgreSQL, or for a query

Connects to:
  outage.py, exception_handlers.py, factory.py - under test
  outages.py - takes a database away
  conftest.py - the app, and signed-in users
"""

import asyncio
import logging
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from redis.exceptions import BusyLoadingError, ResponseError
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app import factory
from app.config import settings
from app.core import outage
from app.core.exceptions import DatabaseUnavailableError, InvalidDataError
from app.core.outage import answered_in_time
from app.models import Base
from app.services.auth_service import auth_service
from tests.conftest import KEYS
from tests.outages import (
    A_MOMENT,
    DATABASES,
    WAYS_TO_BE_AWAY,
    database_away,
    no_answer,
)


POSTGRES_URL = os.environ.get("TEST_POSTGRES_URL", "")

LONGER_THAN_ANY_ANSWER = 30

IS_AWAY = {"detail": "The server cannot reach one of its databases right now"}

ALICE = {"username": "alice", "display_name": "Alice"}

BUNDLE = f"/encryption/prekey-bundle/{uuid4()}"

NEEDS = {
    "postgres": [
        ("POST",
         "/auth/register/begin",
         ALICE),
        ("POST",
         "/auth/authenticate/begin",
         {
             "username": "alice"
         }),
        ("GET",
         "/auth/me",
         None),
        ("POST",
         "/auth/users/search",
         {
             "query": "bob"
         }),
        ("GET",
         "/rooms",
         None),
        ("GET",
         "/encryption/keys",
         None),
        ("POST",
         "/encryption/keys",
         KEYS),
        ("GET",
         BUNDLE,
         None),
    ],
    "redis": [
        ("POST",
         "/auth/authenticate/begin",
         {}),
        ("GET",
         "/auth/me",
         None),
        ("GET",
         "/rooms",
         None),
        ("GET",
         BUNDLE,
         None),
        ("POST",
         "/auth/logout",
         None),
    ],
    "surrealdb": [
        ("GET",
         "/rooms",
         None),
        ("GET",
         "/rooms/rooms:r1",
         None),
        ("GET",
         "/rooms/rooms:r1/messages",
         None),
        ("DELETE",
         "/rooms/rooms:r1",
         None),
    ],
}


def _reports(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """
    What the app itself has logged as an error
    """
    return [
        record for record in caplog.records
        if record.levelno >= logging.ERROR and record.name.startswith("app.")
    ]


@pytest.mark.parametrize("way", WAYS_TO_BE_AWAY)
@pytest.mark.parametrize("database", DATABASES)
async def test_every_route_says_that_a_database_is_away(
    browser,
    register,
    caplog: pytest.LogCaptureFixture,
    database: str,
    way: str,
) -> None:
    async with browser() as client:
        await register(client, "alice")
        async with (
                asyncio.timeout(LONGER_THAN_ANY_ANSWER),
                database_away(database,
                              way),
        ):
            answers = [
                await client.request(method,
                                     path,
                                     json = body)
                for method, path, body in NEEDS[database]
            ]

    assert [answer.status_code for answer in answers] == [503] * len(answers)
    assert [answer.json() for answer in answers] == [IS_AWAY] * len(answers)
    reports = _reports(caplog)
    assert len(reports) == len(answers)
    assert all(database in report.getMessage().lower() for report in reports)
    assert not any(report.exc_info for report in reports)


async def test_a_stranger_is_refused_without_any_database(browser) -> None:
    async with (
            asyncio.timeout(LONGER_THAN_ANY_ANSWER),
            database_away("postgres",
                          "hangs"),
            database_away("redis",
                          "hangs"),
            browser() as stranger,
    ):
        assert (await stranger.get("/rooms")).status_code == 401


async def test_everything_that_a_request_asks_has_one_limit_together(
    browser,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outage, "DATABASE_REQUEST_TIMEOUT_SECONDS", A_MOMENT)
    monkeypatch.setattr(auth_service, "get_user_by_username", no_answer)

    async with asyncio.timeout(LONGER_THAN_ANY_ANSWER), browser() as client:
        answer = await client.post(
            "/auth/authenticate/begin",
            json = {"username": "alice"},
        )

    assert (answer.status_code, answer.json()) == (503, IS_AWAY)
    [report] = _reports(caplog)
    assert "No answer in time" in report.getMessage()


async def test_the_limit_is_over_before_the_answer_is_sent(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[Any] = []

    @asynccontextmanager
    async def watched() -> AsyncGenerator[None]:
        async with answered_in_time():
            yield
        order.append("limit is over")

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        order.append(message.get("status", message["type"]))

    monkeypatch.setattr(outage, "answered_in_time", watched)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/auth/authenticate/begin",
        "query_string": b"",
        "headers": [(b"content-type",
                     b"application/json")],
        "client": ("192.0.2.7",
                   40000),
    }
    await app(scope, receive, send)

    assert order == ["limit is over", 200, "http.response.body"]


@pytest.mark.parametrize(
    ("error",
     "database"),
    [
        (ConnectionRefusedError("refused"),
         "PostgreSQL"),
        (TimeoutError(),
         "PostgreSQL"),
        (OperationalError("SELECT 1",
                          {},
                          Exception("shutting down")),
         "PostgreSQL"),
        (
            InterfaceError(
                "SELECT 1",
                {},
                Exception("closed"),
                connection_invalidated = True
            ),
            "PostgreSQL"
        ),
        (PoolTimeoutError("no connection is free"),
         "PostgreSQL"),
        (RedisConnectionError("refused"),
         "Redis"),
        (RedisTimeoutError("no answer"),
         "Redis"),
        (BusyLoadingError("loading"),
         "Redis"),
    ],
)
async def test_what_a_driver_raises_in_an_outage_names_the_database(
    error: Exception,
    database: str,
) -> None:
    with pytest.raises(DatabaseUnavailableError, match = database) as raised:
        async with answered_in_time():
            raise error

    assert raised.value.__cause__ is error


@pytest.mark.parametrize(
    "error",
    [
        ValueError("not a number"),
        InvalidDataError("Missing credential ID"),
        IntegrityError("INSERT",
                       {},
                       Exception("duplicate key")),
        InterfaceError("SELECT $1",
                       {},
                       Exception("invalid input for $1")),
        ResponseError("WRONGTYPE"),
    ],
)
async def test_a_mistake_is_not_taken_for_an_outage(error: Exception) -> None:
    with pytest.raises(type(error)) as raised:
        async with answered_in_time():
            raise error

    assert raised.value is error


@pytest.mark.parametrize("way", WAYS_TO_BE_AWAY)
@pytest.mark.parametrize("database", DATABASES)
async def test_health_names_the_database_that_is_away(
    browser,
    monkeypatch: pytest.MonkeyPatch,
    database: str,
    way: str,
) -> None:
    monkeypatch.setattr(factory, "HEALTH_TIMEOUT_SECONDS", LONGER_THAN_ANY_ANSWER)
    async with browser() as client:
        before = await client.get("/health")
        async with database_away(database, way):
            during = await client.get("/health")
        after = await client.get("/health")

    assert [answer.status_code for answer in (before, during, after)] == [200, 503, 200]
    services = during.json()["services"]
    assert services == {name: name != database for name in DATABASES}


async def test_health_does_not_wait_for_a_database_that_never_answers(
    browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(factory, "HEALTH_TIMEOUT_SECONDS", A_MOMENT)
    monkeypatch.setattr(factory, "is_database_healthy", no_answer)
    tasks_before = asyncio.all_tasks()

    async with asyncio.timeout(LONGER_THAN_ANY_ANSWER), browser() as client:
        answer = await client.get("/health")
        while asyncio.all_tasks() != tasks_before:
            await asyncio.sleep(0.01)

    assert answer.status_code == 503
    assert answer.json()["services"]["postgres"] is False


async def test_health_asks_all_databases_at_the_same_time(
    browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    everybody_is_asked = asyncio.Barrier(len(DATABASES))

    async def meet_the_others() -> bool:
        await everybody_is_asked.wait()
        return True

    monkeypatch.setattr(factory, "HEALTH_TIMEOUT_SECONDS", LONGER_THAN_ANY_ANSWER)
    monkeypatch.setattr(factory, "is_database_healthy", meet_the_others)
    monkeypatch.setattr(factory.redis_manager, "is_healthy", meet_the_others)
    monkeypatch.setattr(factory.surreal_db, "is_healthy", meet_the_others)

    async with browser() as client:
        assert (await client.get("/health")).status_code == 200


@pytest.mark.skipif(not POSTGRES_URL, reason = "needs a server at TEST_POSTGRES_URL")
@pytest.mark.parametrize(
    ("connections",
     "reason"),
    [(1,
      "QueuePool"),
     (2,
      "PostgreSQL: TimeoutError")],
    ids = ["for a free connection",
           "for a query"],
)
async def test_nobody_waits_long_for_postgres(
    monkeypatch: pytest.MonkeyPatch,
    connections: int,
    reason: str,
) -> None:
    monkeypatch.setattr(Base, "DATABASE_STEP_TIMEOUT_SECONDS", 1.0)
    monkeypatch.setattr(settings, "DB_POOL_SIZE", connections)
    monkeypatch.setattr(settings, "DB_MAX_OVERFLOW", 0)
    pool = Base.open_pool(POSTGRES_URL)

    async with pool.connect():
        with pytest.raises(DatabaseUnavailableError, match = reason):
            async with answered_in_time(), pool.connect() as connection:
                await connection.execute(text("SELECT pg_sleep(60)"))
    await pool.dispose()
