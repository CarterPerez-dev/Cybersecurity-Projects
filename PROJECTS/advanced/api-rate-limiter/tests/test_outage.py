"""
ⒸAngelaMos | 2026
test_outage.py

Tests for what the limiter does while Redis cannot count

The in-process Redis can refuse connections, hang, or answer every
script with an error, like a server that is full or read-only.

Tests:
  Settings - fallback, fail open and fail closed, at startup and later
  Recovery - Redis is used again, by every worker, without a restart
  Cost - an outage delays one request per retry interval
  Not an outage - a dropped connection and a busy connection pool
  Restart - a closed limiter can be started again
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest
from fakeredis import FakeAsyncRedisConnection, FakeServer
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from fastapi_420.config import RateLimiterSettings, StorageSettings
from fastapi_420.exceptions import StorageConnectionError, StorageError
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import RateLimitResult

from tests.conftest import FAKE_REDIS_URL, RequestFactory


pytestmark = pytest.mark.usefixtures("frozen_time", "redis_server")

RETRY_INTERVAL = 0.1
SOCKET_TIMEOUT = 0.1
PARALLEL_REQUESTS = 50

OUT_OF_MEMORY = "OOM command not allowed when used memory > 'maxmemory'."
READ_ONLY = "READONLY You can't write against a read only replica."


class FailingScripts(dict[bytes, bytes]):
    """
    Script cache of a server on which every script ends in an error
    """
    def __init__(self, error: str) -> None:
        super().__init__()
        self.script = f"return redis.error_reply([[{error}]])".encode()

    def __getitem__(self, sha: bytes) -> bytes:
        return self.script


def create_limiter(
    fallback: bool = True,
    fail_open: bool = True,
    **storage: Any,
) -> RateLimiter:
    """
    Create a limiter that counts in Redis and tries it again quickly
    """
    return RateLimiter(
        RateLimiterSettings(
            LOG_VIOLATIONS = False,
            FAIL_OPEN = fail_open,
            storage = StorageSettings(
                REDIS_URL = FAKE_REDIS_URL,
                REDIS_SOCKET_TIMEOUT = SOCKET_TIMEOUT,
                REDIS_RETRY_INTERVAL = RETRY_INTERVAL,
                FALLBACK_TO_MEMORY = fallback,
                **storage,
            ),
        )
    )


async def check(limiter: RateLimiter, rule: str = "2/minute") -> RateLimitResult:
    """
    Check one request of the same client
    """
    return await limiter.check(RequestFactory.create(), rule, raise_on_limit = False)


async def count_allowed(limiter: RateLimiter, attempts: int = 4) -> int:
    """
    Send requests at 2/minute and count how many pass
    """
    return sum([(await check(limiter)).allowed for _ in range(attempts)])


class TestSettings:
    """
    Tests for FALLBACK_TO_MEMORY and FAIL_OPEN
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("fail_open", [True, False])
    @pytest.mark.parametrize("at_startup", [True, False])
    async def test_fallback_keeps_limiting(
        self,
        redis_server: FakeServer,
        at_startup: bool,
        fail_open: bool,
    ) -> None:
        limiter = create_limiter(fallback = True, fail_open = fail_open)

        redis_server.connected = not at_startup
        await limiter.init()
        redis_server.connected = False
        allowed = await count_allowed(limiter)
        await limiter.close()

        assert allowed == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("at_startup", [True, False])
    async def test_fail_open_allows_everything_without_a_fallback(
        self,
        redis_server: FakeServer,
        at_startup: bool,
    ) -> None:
        limiter = create_limiter(fallback = False, fail_open = True)

        redis_server.connected = not at_startup
        await limiter.init()
        redis_server.connected = False
        results = [await check(limiter) for _ in range(4)]
        await limiter.close()

        assert results == [RateLimitResult.unlimited()] * 4

    @pytest.mark.asyncio
    async def test_fail_closed_rejects_everything_without_a_fallback(
        self,
        redis_server: FakeServer,
    ) -> None:
        limiter = create_limiter(fallback = False, fail_open = False)
        await limiter.init()

        redis_server.connected = False
        for _ in range(4):
            with pytest.raises(StorageError):
                await check(limiter)
        await limiter.close()

    @pytest.mark.asyncio
    async def test_fail_closed_does_not_start_without_redis(
        self,
        redis_server: FakeServer,
    ) -> None:
        limiter = create_limiter(fallback = False, fail_open = False)

        redis_server.connected = False
        for _ in range(2):
            with pytest.raises(StorageConnectionError):
                await limiter.init()
        with pytest.raises(StorageError):
            await check(limiter)
        await limiter.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [OUT_OF_MEMORY, READ_ONLY])
    async def test_server_that_only_answers_pings_is_an_outage(
        self,
        redis_server: FakeServer,
        error: str,
    ) -> None:
        limiter = create_limiter()
        await limiter.init()

        redis_server.script_cache = FailingScripts(error)
        allowed = await count_allowed(limiter)
        answers_pings = await limiter._storage.health_check()
        await limiter.close()

        assert (allowed, answers_pings) == (2, True)

    @pytest.mark.asyncio
    async def test_failed_start_leaves_no_task_running(
        self,
        redis_server: FakeServer,
    ) -> None:
        tasks = asyncio.all_tasks()
        limiter = create_limiter(fail_open = False)

        redis_server.connected = False
        for _ in range(4):
            await check(limiter)
        await limiter.close()

        assert asyncio.all_tasks() == tasks


class TestRecovery:
    """
    Tests for a Redis that comes back
    """
    @pytest.mark.asyncio
    async def test_redis_that_starts_late_is_shared_by_all_workers(
        self,
        redis_server: FakeServer,
    ) -> None:
        workers = [create_limiter() for _ in range(2)]

        redis_server.connected = False
        for worker in workers:
            await worker.init()
        redis_server.connected = True
        await asyncio.sleep(RETRY_INTERVAL)
        results = [
            await check(workers[i % len(workers)],
                        "10/minute") for i in range(40)
        ]
        for worker in workers:
            await worker.close()

        assert sum(result.allowed for result in results) == 10
        assert len(redis_server.dbs[0]) == 1

    @pytest.mark.asyncio
    async def test_outage_is_logged_when_it_starts_and_when_it_ends(
        self,
        redis_server: FakeServer,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        limiter = create_limiter()
        await limiter.init()

        with caplog.at_level(logging.INFO, logger = "fastapi_420"):
            caplog.clear()
            redis_server.connected = False
            for _ in range(3):
                await count_allowed(limiter)
                await asyncio.sleep(RETRY_INTERVAL)
            redis_server.connected = True
            await count_allowed(limiter)
        await limiter.close()

        assert [record.levelname for record in caplog.records] == ["WARNING", "INFO"]


class TestCost:
    """
    Tests for how many requests wait for a Redis that hangs
    """
    @staticmethod
    def hang(monkeypatch: pytest.MonkeyPatch) -> list[float]:
        """
        Let Redis accept every command and answer none, and list how
        long each attempt waited for an answer
        """
        waits: list[float] = []

        async def time_out(connection: FakeAsyncRedisConnection, **_: Any) -> None:
            waits.append(connection.socket_timeout)
            await asyncio.sleep(connection.socket_timeout)
            await connection.disconnect()
            raise RedisTimeoutError("Timeout reading from redis.test:6379")

        monkeypatch.setattr(FakeAsyncRedisConnection, "read_response", time_out)
        return waits

    @pytest.mark.asyncio
    async def test_hanging_redis_delays_one_request_per_interval(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limiter = create_limiter()
        await check(limiter)
        waits = self.hang(monkeypatch)

        await check(limiter)
        attempts = [len(waits)]
        for pause in (0, RETRY_INTERVAL):
            await asyncio.sleep(pause)
            await asyncio.gather(*(check(limiter) for _ in range(PARALLEL_REQUESTS)))
            attempts.append(len(waits))
        await limiter.close()

        assert attempts == [1, 1, 2]
        assert set(waits) == {SOCKET_TIMEOUT}

    @pytest.mark.asyncio
    async def test_waiting_for_a_free_connection_ends_after_the_timeout(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limiter = create_limiter(REDIS_MAX_CONNECTIONS = 1)
        await check(limiter)
        waits = self.hang(monkeypatch)

        await asyncio.gather(*(check(limiter) for _ in range(PARALLEL_REQUESTS)))
        await limiter.close()

        assert len(waits) <= 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("repeated", "attempts"), [(False, 1), (True, 2)])
    async def test_timeout_is_only_repeated_if_configured(
        self,
        monkeypatch: pytest.MonkeyPatch,
        repeated: bool,
        attempts: int,
    ) -> None:
        limiter = create_limiter(REDIS_RETRY_ON_TIMEOUT = repeated)
        await check(limiter)
        waits = self.hang(monkeypatch)

        await check(limiter)
        await limiter.close()

        assert len(waits) == attempts

    def test_by_default_one_request_at_a_time_waits_for_redis(self) -> None:
        settings = StorageSettings()

        assert settings.REDIS_SOCKET_TIMEOUT < settings.REDIS_RETRY_INTERVAL
        assert settings.REDIS_RETRY_ON_TIMEOUT is False


class TestNotAnOutage:
    """
    Tests for problems that must not switch the limiter to its fallback
    """
    @pytest.mark.asyncio
    async def test_dropped_connection_is_replaced(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limiter = create_limiter()
        await check(limiter)
        read_response = FakeAsyncRedisConnection.read_response

        async def drop(connection: FakeAsyncRedisConnection, **options: Any) -> Any:
            monkeypatch.setattr(
                FakeAsyncRedisConnection,
                "read_response",
                read_response
            )
            await connection.disconnect()
            raise RedisConnectionError("Connection closed by server.")

        monkeypatch.setattr(FakeAsyncRedisConnection, "read_response", drop)
        result = await check(limiter)
        await limiter.close()

        assert result.remaining == 0

    @pytest.mark.asyncio
    async def test_busy_pool_does_not_open_a_second_budget(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limiter = create_limiter(REDIS_MAX_CONNECTIONS = 2)
        read_response = FakeAsyncRedisConnection.read_response
        connections = set()

        async def take_a_moment(
            connection: FakeAsyncRedisConnection,
            **options: Any,
        ) -> Any:
            connections.add(connection)
            await asyncio.sleep(0)
            return await read_response(connection, **options)

        monkeypatch.setattr(FakeAsyncRedisConnection, "read_response", take_a_moment)
        results = await asyncio.gather(
            *(check(limiter,
                    "10/minute") for _ in range(PARALLEL_REQUESTS))
        )
        await limiter.close()

        assert len(connections) == 2
        assert sum(result.allowed for result in results) == 10


class TestRestart:
    """
    Tests for a limiter that is closed and started again
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("fallback", [True, False])
    async def test_memory_storage_limits_again(
        self,
        fallback: bool,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            storage = StorageSettings(FALLBACK_TO_MEMORY = fallback),
        )
        limiter = RateLimiter(settings, MemoryStorage())

        allowed = []
        for _ in range(2):
            await limiter.init()
            allowed.append(await count_allowed(limiter))
            await limiter.close()

        assert allowed == [2, 2]
        assert caplog.records == []

    @pytest.mark.asyncio
    async def test_outage_does_not_outlive_the_limiter(
        self,
        redis_server: FakeServer,
    ) -> None:
        limiter = create_limiter()

        redis_server.connected = False
        await check(limiter)
        await limiter.close()
        redis_server.connected = True
        await limiter.init()
        await check(limiter)
        await limiter.close()

        assert len(redis_server.dbs[0]) == 1
