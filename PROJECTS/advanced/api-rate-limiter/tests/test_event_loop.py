"""
ⒸAngelaMos | 2026
test_event_loop.py

Tests for Redis connections and the event loop they belong to

A connection only works in the loop that opened it, and its timeout
keeps running while the loop is blocked. Neither shows without a real
connection, so these tests reach the in-process Redis over a socket.

Tests:
  New loop - a limiter works in every loop, and the connections of a
    loop are closed when it ends or when the limiter is closed in it
  Blocked loop - code that blocks the loop for less than the timeout
    does not look like an outage
"""
from __future__ import annotations

import asyncio
import gc
import time
import warnings
import weakref
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from fakeredis import TcpFakeServer
from fastapi import FastAPI
from redis.asyncio.connection import Connection
from starlette.testclient import TestClient

from fastapi_420.config import RateLimiterSettings, StorageSettings
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware
from fastapi_420.storage import RedisStorage

from tests.conftest import RequestFactory


pytestmark = pytest.mark.usefixtures("frozen_time")

SECONDS_BLOCKED = 1.2


@pytest.fixture
def limiter(redis_url: str) -> RateLimiter:
    """
    Create a limiter that counts in the Redis behind the socket
    """
    storage = StorageSettings(REDIS_URL = redis_url)
    return RateLimiter(RateLimiterSettings(LOG_VIOLATIONS = False, storage = storage))


@pytest.fixture
def connections(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """
    List the connections that the Redis behind the socket accepts
    """
    accepted: list[Any] = []

    def accept(server: TcpFakeServer, connection: Any, address: Any) -> bool:
        """
        Note where a connection comes from, and accept it
        """
        accepted.append(address)
        return True

    monkeypatch.setattr(TcpFakeServer, "verify_request", accept)
    return accepted


@pytest.fixture
def closed(monkeypatch: pytest.MonkeyPatch) -> list[Connection]:
    """
    List the connections that the client has closed
    """
    disconnect = Connection.disconnect
    finished: list[Connection] = []

    async def record(connection: Connection, *args: Any, **options: Any) -> None:
        """
        Close a connection, then note it
        """
        await disconnect(connection, *args, **options)
        finished.append(connection)

    monkeypatch.setattr(Connection, "disconnect", record)
    return finished


async def count(limiter: RateLimiter) -> int:
    """
    Count one request of the same client and return how many are left
    """
    result = await limiter.check(RequestFactory.create(), "5/minute")
    return result.remaining


class TestNewLoop:
    """
    Tests for a limiter that is used in more than one event loop
    """
    def test_every_loop_counts_in_the_same_redis(self, limiter: RateLimiter) -> None:
        remaining = [asyncio.run(count(limiter)) for _ in range(3)]

        assert remaining == [4, 3, 2]

    def test_loops_that_take_turns_keep_their_connections(
        self,
        limiter: RateLimiter,
        connections: list[Any],
    ) -> None:
        with asyncio.Runner() as first, asyncio.Runner() as second:
            remaining = [loop.run(count(limiter)) for loop in (first, second)]
            opened = len(connections)
            remaining += [loop.run(count(limiter)) for loop in (first, second)]

        assert remaining == [4, 3, 2, 1]
        assert len(connections) == opened

    def test_client_that_opens_a_loop_per_request_is_limited(
        self,
        limiter: RateLimiter,
    ) -> None:
        app = FastAPI()
        app.add_middleware(
            RateLimitMiddleware,
            limiter = limiter,
            default_limit = "2/minute",
        )

        @app.get("/items")
        async def get_items() -> list[str]:
            return []

        client = TestClient(app)
        statuses = [client.get("/items").status_code for _ in range(4)]

        assert statuses == [200] * 2 + [HTTP_420_ENHANCE_YOUR_CALM] * 2

    def test_limiter_can_be_closed_in_another_loop(self, limiter: RateLimiter) -> None:
        before = asyncio.run(count(limiter))
        asyncio.run(limiter.close())
        after = asyncio.run(count(limiter))

        assert (before, after) == (4, 3)

    def test_closing_the_storage_leaves_other_loops_alone(
        self,
        redis_url: str,
        connections: list[Any],
    ) -> None:
        storage = RedisStorage(url = redis_url)
        with asyncio.Runner() as first, asyncio.Runner() as second:
            first.run(storage.connect())
            second.run(storage.close())
            is_healthy = first.run(storage.health_check())

        assert is_healthy
        assert len(connections) == 1

    def test_storage_is_connected_until_it_or_the_loop_is_closed(
        self,
        redis_url: str,
    ) -> None:
        storage = RedisStorage(url = redis_url)
        states = [storage.is_connected]

        with asyncio.Runner() as loop:
            for step in (storage.connect, storage.close, storage.connect):
                loop.run(step())
                states.append(storage.is_connected)
        states.append(storage.is_connected)

        assert states == [False, True, False, True, False]

    @pytest.mark.parametrize(
        "steps",
        [
            [RedisStorage.connect],
            [RedisStorage.connect,
             RedisStorage.close],
            [RedisStorage.connect,
             RedisStorage.close,
             RedisStorage.connect],
        ],
        ids = ["left open",
               "closed",
               "opened again"],
    )
    def test_connections_are_closed_with_their_loop(
        self,
        redis_url: str,
        recwarn: pytest.WarningsRecorder,
        steps: list[Callable[[RedisStorage],
                             Awaitable[None]]],
    ) -> None:
        storage = RedisStorage(url = redis_url)

        async def use() -> None:
            for step in steps:
                await step(storage)

        gc.collect()
        recwarn.clear()
        warnings.simplefilter("always", ResourceWarning)

        for _ in range(2):
            asyncio.run(use())
        gc.collect()

        assert [str(warning.message) for warning in recwarn] == []

    @pytest.mark.asyncio
    async def test_closing_waits_until_the_connections_are_closed(
        self,
        redis_url: str,
        closed: list[Connection],
    ) -> None:
        storage = RedisStorage(url = redis_url)
        await storage.connect()
        await storage.close()

        assert len(closed) == 1

    @pytest.mark.asyncio
    async def test_running_check_ends_before_its_connection_is_closed(
        self,
        limiter: RateLimiter,
        closed: list[Connection],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        send_command = Connection.send_command
        sent = asyncio.Event()

        async def send(connection: Connection, *args: Any, **options: Any) -> None:
            await send_command(connection, *args, **options)
            sent.set()

        before = await count(limiter)
        closed.clear()
        monkeypatch.setattr(Connection, "send_command", send)
        check = asyncio.create_task(count(limiter))
        await sent.wait()
        await limiter.close()
        closed_too_early = len(closed)

        assert (before, await check) == (4, 3)
        assert (closed_too_early, len(closed)) == (0, 1)

    def test_loops_that_are_over_are_forgotten(self, redis_url: str) -> None:
        storage = RedisStorage(url = redis_url)
        loops: weakref.WeakSet[asyncio.AbstractEventLoop] = weakref.WeakSet()

        async def use_in_new_loop() -> None:
            loops.add(asyncio.get_running_loop())
            assert await storage.health_check()

        for _ in range(5):
            asyncio.run(use_in_new_loop())
        gc.collect()

        assert len(loops) <= 1


class TestBlockedLoop:
    """
    Tests for an app that blocks its event loop
    """
    @staticmethod
    def block_while_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
        """
        Block the loop once, right after a check starts to wait for Redis

        A loop only looks for replies between two rounds of callbacks.
        Sending and blocking happen in the same round, so the reply
        always arrives while the loop is blocked
        """
        send_command = Connection.send_command
        pauses = iter([SECONDS_BLOCKED])

        async def send(connection: Connection, *args: Any, **options: Any) -> None:
            loop = asyncio.get_running_loop()
            next_round = loop.create_future()
            loop.call_soon(next_round.set_result, None)
            loop.call_soon(loop.call_soon, time.sleep, next(pauses, 0))
            await next_round
            await send_command(connection, *args, **options)

        monkeypatch.setattr(Connection, "send_command", send)

    @pytest.mark.asyncio
    async def test_blocked_loop_is_not_taken_for_an_outage(
        self,
        limiter: RateLimiter,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        before = await count(limiter)
        self.block_while_waiting(monkeypatch)
        during = await count(limiter)
        await limiter.close()

        assert (before, during) == (4, 3)
