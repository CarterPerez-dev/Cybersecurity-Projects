"""
ⒸAngelaMos | 2026
test_outage.py

Tests for what the limiter does while Redis cannot count

The in-process Redis can refuse connections, hang, or answer every
script with an error, like a server that is full or read-only.

Tests:
  Settings - fallback, fail open and fail closed, at startup and later,
    and the reason in the log
  Recovery - Redis is used again, by every worker, without a restart,
    and what was counted in memory is kept until it has expired. An
    open circuit does not ask Redis, so it cannot end an outage
  Cost - an outage delays one request per retry interval, and nobody
    who waits for a connection
  Not an outage - a dropped connection, and a connection pool that is
    busy. Whoever waits too long for it is rejected and counted nowhere
  Restart - a closed limiter can be started again
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
import time_machine
from fakeredis import FakeAsyncRedisConnection, FakeServer
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from fastapi_420 import limiter as limiter_module
from fastapi_420.config import (
    DefenseSettings,
    RateLimiterSettings,
    StorageSettings,
)
from fastapi_420.exceptions import StorageConnectionError, StorageError
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import MemoryStorage, RedisStorage
from fastapi_420.storage.redis_backend import LUA_SCRIPTS
from fastapi_420.types import RateLimitResult

from tests.conftest import FAKE_REDIS_URL, WINDOW_MINUTE, RequestFactory


pytestmark = pytest.mark.usefixtures("frozen_time", "redis_server")

RETRY_INTERVAL = 5.0
SOCKET_TIMEOUT = 0.1
LONG_TIMEOUT = 60.0
PARALLEL_REQUESTS = 50

OUT_OF_MEMORY = "OOM command not allowed when used memory > 'maxmemory'."
READ_ONLY = "READONLY You can't write against a read only replica."


def create_limiter(
    fallback: bool = True,
    fail_open: bool = True,
    circuit_threshold: int | None = None,
    **storage: Any,
) -> RateLimiter:
    """
    Create a limiter that counts in Redis and does not wait for it long

    It only has a circuit breaker if it gets a threshold for one
    """
    options = {
        "REDIS_URL": FAKE_REDIS_URL,
        "REDIS_SOCKET_TIMEOUT": SOCKET_TIMEOUT,
        "REDIS_RETRY_INTERVAL": RETRY_INTERVAL,
        "FALLBACK_TO_MEMORY": fallback,
        **storage,
    }
    return RateLimiter(
        RateLimiterSettings(
            LOG_VIOLATIONS = False,
            FAIL_OPEN = fail_open,
            KEY_PREFIX = "shop",
            storage = StorageSettings(**options),
            defense = DefenseSettings(
                ENABLED = circuit_threshold is not None,
                CIRCUIT_THRESHOLD = circuit_threshold or 1,
            ),
        )
    )


@pytest.fixture
def pass_interval(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """
    Stop the clock the limiter measures outages with, and return a
    function that moves it on by one retry interval
    """
    clock = SimpleNamespace(now = time.monotonic())
    stopped = SimpleNamespace(monotonic = lambda: clock.now)
    monkeypatch.setattr(limiter_module, "time", stopped)

    def move_on() -> None:
        """
        Let one retry interval pass
        """
        clock.now += RETRY_INTERVAL

    return move_on


def refuse_scripts(monkeypatch: pytest.MonkeyPatch, error: str) -> None:
    """
    Let Redis answer pings, and every script with an error
    """
    for name in LUA_SCRIPTS:
        script = f"return redis.error_reply([[{error}]])"
        monkeypatch.setitem(LUA_SCRIPTS, name, script)


def hang(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """
    Let Redis accept every command and answer none, and list how long
    each attempt waited for an answer
    """
    waits: list[float] = []

    async def time_out(connection: FakeAsyncRedisConnection, **_: Any) -> None:
        """
        Wait until the timeout is over, then fail as redis-py does
        """
        waits.append(connection.socket_timeout)
        await asyncio.sleep(connection.socket_timeout)
        await connection.disconnect()
        raise RedisTimeoutError("Timeout reading from redis.test:6379")

    monkeypatch.setattr(FakeAsyncRedisConnection, "read_response", time_out)
    return waits


def slow_down(
    monkeypatch: pytest.MonkeyPatch,
    seconds: float,
) -> set[FakeAsyncRedisConnection]:
    """
    Let Redis take its time for every answer, and collect the
    connections it answers on
    """
    read_response = FakeAsyncRedisConnection.read_response
    connections = set()

    async def answer(connection: FakeAsyncRedisConnection, **options: Any) -> Any:
        """
        Wait, then answer
        """
        connections.add(connection)
        await asyncio.sleep(seconds)
        return await read_response(connection, **options)

    monkeypatch.setattr(FakeAsyncRedisConnection, "read_response", answer)
    return connections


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
        caplog: pytest.LogCaptureFixture,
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
        assert "Rate limit storage is unavailable" in caplog.text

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
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        error: str,
    ) -> None:
        refuse_scripts(monkeypatch, error)
        limiter = create_limiter()
        await limiter.init()

        allowed = await count_allowed(limiter)
        answers_pings = await limiter._storage.health_check()
        await limiter.close()

        assert (allowed, answers_pings) == (2, True)
        assert "Rate limit storage is unavailable" in caplog.text

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [OUT_OF_MEMORY, READ_ONLY])
    async def test_log_says_why_redis_does_not_count(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        error: str,
    ) -> None:
        refuse_scripts(monkeypatch, error)
        limiter = create_limiter()
        await limiter.init()

        await check(limiter)
        await limiter.close()

        [message] = caplog.messages
        assert "counting in memory: " in message
        assert message.endswith(error.partition(" ")[2])

    @pytest.mark.asyncio
    async def test_log_names_an_error_of_a_storage_that_gives_no_reason(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        limiter = create_limiter()
        await limiter.init()

        async def fail(**_: Any) -> None:
            """
            Fail without the exception that was the cause
            """
            raise StorageError("check")

        monkeypatch.setattr(limiter._storage, "increment", fail)
        await check(limiter)
        await limiter.close()

        [message] = caplog.messages
        assert "Storage operation 'check' failed" in message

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
        pass_interval: Callable[[],
                                None],
    ) -> None:
        workers = [create_limiter() for _ in range(2)]

        redis_server.connected = False
        for worker in workers:
            await worker.init()
        redis_server.connected = True
        pass_interval()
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
        pass_interval: Callable[[],
                                None],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        limiter = create_limiter()
        await limiter.init()

        with caplog.at_level(logging.INFO, logger = "fastapi_420"):
            caplog.clear()
            redis_server.connected = False
            for _ in range(3):
                await count_allowed(limiter)
                pass_interval()
            redis_server.connected = True
            await count_allowed(limiter)
        await limiter.close()

        assert [record.levelname for record in caplog.records] == ["WARNING", "INFO"]

    @pytest.mark.asyncio
    async def test_open_circuit_does_not_pass_for_a_redis_that_is_back(
        self,
        redis_server: FakeServer,
        pass_interval: Callable[[],
                                None],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        limiter = create_limiter(circuit_threshold = 1)

        with caplog.at_level(logging.INFO, logger = "fastapi_420"):
            redis_server.connected = False
            before = await count_allowed(limiter)
            pass_interval()
            after = await count_allowed(limiter)
        await limiter.close()

        assert (before, after) == (1, 0)
        assert "Circuit breaker tripped" in caplog.messages
        assert "Rate limit storage is available again" not in caplog.messages

    @pytest.mark.asyncio
    async def test_counters_of_an_outage_are_removed_once_they_have_expired(
        self,
        redis_server: FakeServer,
        pass_interval: Callable[[],
                                None],
        frozen_time: time_machine.Traveller,
    ) -> None:
        limiter = create_limiter()

        redis_server.connected = False
        await check(limiter)
        redis_server.connected = True
        pass_interval()
        counters = []
        for _ in range(3):
            await check(limiter)
            counters.append(len(limiter._fallback_storage._windows))
            frozen_time.shift(WINDOW_MINUTE + 1)
        await limiter.close()

        assert counters == [1, 1, 0]

    @pytest.mark.asyncio
    async def test_redis_that_comes_and_goes_does_not_open_new_budgets(
        self,
        redis_server: FakeServer,
        pass_interval: Callable[[],
                                None],
    ) -> None:
        limiter = create_limiter()

        allowed = []
        for connected in (False, True, False, True):
            redis_server.connected = connected
            allowed.append(await count_allowed(limiter))
            pass_interval()
        await limiter.close()

        assert allowed == [2, 2, 0, 0]


class TestCost:
    """
    Tests for how many requests wait for a Redis that hangs
    """
    @pytest.mark.asyncio
    async def test_hanging_redis_delays_one_request_per_interval(
        self,
        monkeypatch: pytest.MonkeyPatch,
        pass_interval: Callable[[],
                                None],
    ) -> None:
        limiter = create_limiter()
        await check(limiter)
        waits = hang(monkeypatch)

        await check(limiter)
        attempts = []
        for _ in range(3):
            await asyncio.gather(*(check(limiter) for _ in range(PARALLEL_REQUESTS)))
            attempts.append(len(waits))
            pass_interval()
        await limiter.close()

        assert attempts == [1, 2, 3]
        assert set(waits) == {SOCKET_TIMEOUT}

    @pytest.mark.asyncio
    async def test_requests_that_wait_for_a_connection_are_part_of_the_outage(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limiter = create_limiter(REDIS_MAX_CONNECTIONS = 1)
        await check(limiter)
        waits = hang(monkeypatch)

        results = await asyncio.gather(
            *(check(limiter) for _ in range(PARALLEL_REQUESTS))
        )
        await limiter.close()

        assert len(waits) == 1
        assert sum(result.allowed for result in results) == 2
        assert {result.limit for result in results} == {2}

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
        waits = hang(monkeypatch)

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
    @pytest.mark.parametrize(
        "storage",
        [
            {
                "REDIS_MAX_CONNECTIONS": 2
            },
            {
                "REDIS_URL": f"{FAKE_REDIS_URL}?max_connections=2"
            },
        ],
        ids = ["setting",
               "url"],
    )
    async def test_requests_take_turns_with_the_connections(
        self,
        monkeypatch: pytest.MonkeyPatch,
        storage: dict[str,
                      Any],
    ) -> None:
        limiter = create_limiter(REDIS_SOCKET_TIMEOUT = LONG_TIMEOUT, **storage)
        connections = slow_down(monkeypatch, 0)

        results = await asyncio.gather(
            *(check(limiter,
                    "10/minute") for _ in range(PARALLEL_REQUESTS))
        )
        await limiter.close()

        assert len(connections) == 2
        assert sum(result.allowed for result in results) == 10
        assert {result.limit for result in results} == {10}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("fallback",
         "fail_open"),
        [(True,
          True),
         (False,
          True),
         (False,
          False)],
    )
    async def test_request_that_waits_too_long_for_one_is_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        fallback: bool,
        fail_open: bool,
    ) -> None:
        limiter = create_limiter(fallback, fail_open, REDIS_MAX_CONNECTIONS = 1)
        await check(limiter)
        slow_down(monkeypatch, 2 * SOCKET_TIMEOUT)

        served, *rejected = await asyncio.gather(*(check(limiter) for _ in range(5)))
        counted_in_memory = getattr(limiter._fallback_storage, "_windows", {})
        await limiter.close()

        assert (served.allowed, served.limit) == (True, 2)
        assert [result.allowed for result in rejected] == [False] * 4
        assert {result.limit for result in rejected} == {0}
        assert {result.retry_after for result in rejected} == {SOCKET_TIMEOUT}
        assert len(counted_in_memory) == 0

        [message] = caplog.messages
        assert "too busy" in message
        assert "with a maximum of 1. REDIS_MAX_CONNECTIONS is too low" in message

    @pytest.mark.asyncio
    async def test_lack_of_connections_is_logged_once_per_interval(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        pass_interval: Callable[[],
                                None],
    ) -> None:
        limiter = create_limiter(REDIS_MAX_CONNECTIONS = 1)
        await check(limiter)
        slow_down(monkeypatch, 2 * SOCKET_TIMEOUT)

        logged = []
        for _ in range(2):
            for _ in range(2):
                await asyncio.gather(*(check(limiter) for _ in range(3)))
                logged.append(len(caplog.messages))
            pass_interval()
        await limiter.close()

        assert logged == [1, 1, 2, 2]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("hangs", [False, True], ids = ["busy", "hanging"])
    async def test_health_check_tells_busy_from_hanging(
        self,
        monkeypatch: pytest.MonkeyPatch,
        hangs: bool,
    ) -> None:
        storage = RedisStorage(
            url = FAKE_REDIS_URL,
            max_connections = 1,
            socket_timeout = SOCKET_TIMEOUT,
        )
        await storage.connect()
        if hangs:
            hang(monkeypatch)
        else:
            slow_down(monkeypatch, 2 * SOCKET_TIMEOUT)

        _, is_healthy = await asyncio.gather(
            storage.health_check(),
            storage.health_check(),
        )
        await storage.close()

        assert is_healthy is not hangs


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
