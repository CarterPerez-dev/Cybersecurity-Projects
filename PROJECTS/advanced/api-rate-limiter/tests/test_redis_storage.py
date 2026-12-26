"""
ⒸAngelaMos | 2026
test_redis_storage.py

Tests for RedisStorage with the real Lua scripts

The redis_server fixture runs an in-process Redis that executes Lua,
so these tests cover the scripts, the client and the error handling
together. No server has to be running.

Tests:
  Script cache - a flushed or restarted Redis does not cause errors
  Windows - how much passes around the end of a window
  Token bucket - how long it is remembered and what it reports
  Agreement - memory and Redis give the same answers
  Credentials - the password never reaches logs, errors or repr()
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import astuple
from typing import Any

import pytest
import time_machine
from fakeredis import FakeServer
from pydantic import ValidationError
from redis.asyncio import Redis
from redis.exceptions import ResponseError

from fastapi_420.algorithms import create_algorithm
from fastapi_420.algorithms.base import BaseAlgorithm
from fastapi_420.algorithms.fixed_window import FixedWindowAlgorithm
from fastapi_420.algorithms.sliding_window import SlidingWindowAlgorithm
from fastapi_420.algorithms.token_bucket import TokenBucketAlgorithm
from fastapi_420.config import RateLimiterSettings, StorageSettings
from fastapi_420.exceptions import StorageConnectionError, StorageError
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import MemoryStorage, RedisStorage, Storage
from fastapi_420.types import Algorithm

from tests.conftest import (
    ALGORITHMS,
    FAKE_REDIS_URL,
    FROZEN_TIME,
    WINDOW_DAY,
    WINDOW_HOUR,
    WINDOW_MINUTE,
    RequestFactory,
    RuleFactory,
)


pytestmark = pytest.mark.usefixtures("frozen_time", "redis_server")

PASSWORD = "s3cr3t-pw"
URL_WITH_PASSWORD = f"redis://app:{PASSWORD}@redis.test:6379/0"
URL_WITH_A_TYPO = URL_WITH_PASSWORD.replace("redis:", "reddis:")


async def flush_scripts() -> None:
    """
    Empty the script cache, as a restart or a failover does
    """
    client = Redis.from_url(FAKE_REDIS_URL)
    await client.script_flush()
    await client.aclose()


class TestScriptCache:
    """
    Tests for a Redis that no longer knows the Lua scripts
    """
    @pytest.mark.asyncio
    async def test_flushed_scripts_are_loaded_again(self) -> None:
        storage = RedisStorage(url = FAKE_REDIS_URL)
        await storage.connect()

        remaining = []
        for _ in range(2):
            result = await storage.increment("key", WINDOW_MINUTE, 5)
            remaining.append(result.remaining)
            await flush_scripts()
        await storage.close()

        assert remaining == [4, 3]

    @pytest.mark.asyncio
    async def test_limiter_works_again_after_a_restart(
        self,
        redis_server: FakeServer,
    ) -> None:
        settings = StorageSettings(
            REDIS_URL = FAKE_REDIS_URL,
            REDIS_RETRY_INTERVAL = 0.1,
        )
        limiter = RateLimiter(RateLimiterSettings(storage = settings))
        await limiter.init()

        async def remaining() -> int:
            result = await limiter.check(RequestFactory.create(), "5/minute")
            return result.remaining

        before = [await remaining(), await remaining()]
        redis_server.connected = False
        during = await remaining()
        redis_server.connected = True
        await flush_scripts()
        await asyncio.sleep(settings.REDIS_RETRY_INTERVAL)
        after = await remaining()
        await limiter.close()

        assert (before, during, after) == ([4, 3], 4, 2)

    @pytest.mark.asyncio
    async def test_storage_works_after_a_failed_first_connection(
        self,
        redis_server: FakeServer,
    ) -> None:
        storage = RedisStorage(url = FAKE_REDIS_URL)

        redis_server.connected = False
        with pytest.raises(StorageConnectionError):
            await storage.connect()
        assert await storage.health_check() is False

        redis_server.connected = True
        result = await storage.increment("key", WINDOW_MINUTE, 5)
        assert await storage.health_check() is True
        await storage.close()

        assert result.remaining == 4

    @pytest.mark.asyncio
    async def test_script_that_cannot_be_loaded_is_a_storage_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        storage = RedisStorage(url = FAKE_REDIS_URL)
        await storage.connect()
        await flush_scripts()

        async def refuse(*_: object) -> None:
            raise ResponseError("OOM command not allowed")

        monkeypatch.setattr(Redis, "script_load", refuse)

        with pytest.raises(StorageError):
            await storage.increment("key", WINDOW_MINUTE, 5)


class TestWindows:
    """
    Tests for how many requests pass around the end of a window
    """
    @staticmethod
    async def count_allowed(
        algorithm: BaseAlgorithm,
        storage: Storage,
        window: int,
        timestamps: list[float],
        limit: int = 10,
    ) -> list[int]:
        """
        Send twice the limit at each moment and count how much passes
        """
        rule = RuleFactory.create(requests = limit, window_seconds = window)

        allowed = []
        for timestamp in timestamps:
            results = [
                await algorithm.check(storage,
                                      "key",
                                      rule,
                                      timestamp) for _ in range(2 * limit)
            ]
            allowed.append(sum(result.allowed for result in results))
        return allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize("window", [WINDOW_MINUTE, WINDOW_DAY])
    async def test_fixed_window_starts_empty(
        self,
        storage: Storage,
        window: int,
    ) -> None:
        boundary = FROZEN_TIME - FROZEN_TIME % window + window

        allowed = await self.count_allowed(
            FixedWindowAlgorithm(),
            storage,
            window,
            [boundary - 1,
             boundary + 0.5],
        )

        assert allowed == [10, 10]

    @pytest.mark.asyncio
    async def test_sliding_window_starts_with_part_of_the_previous_one(
        self,
        storage: Storage,
    ) -> None:
        allowed = await self.count_allowed(
            SlidingWindowAlgorithm(),
            storage,
            WINDOW_MINUTE,
            [FROZEN_TIME + 59.9,
             FROZEN_TIME + 60.5,
             FROZEN_TIME + 90],
            limit = 100,
        )

        assert allowed == [100, 1, 49]

    @pytest.mark.asyncio
    async def test_stacked_rules_deny_in_the_last_half_second(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
    ) -> None:
        frozen_time.move_to(FROZEN_TIME + WINDOW_HOUR - 0.5)
        limiter = RateLimiter(storage = storage)

        results = [
            await limiter.check(
                RequestFactory.create(),
                "2/minute",
                "2/hour",
                raise_on_limit = False,
            ) for _ in range(3)
        ]

        assert [result.allowed for result in results] == [True, True, False]
        assert results[-1].retry_after == 0.5

    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    async def test_nothing_is_left_in_redis_after_two_windows(
        self,
        frozen_time: time_machine.Traveller,
        algorithm: Algorithm,
    ) -> None:
        storage = RedisStorage(url = FAKE_REDIS_URL)
        client = Redis.from_url(FAKE_REDIS_URL)
        rule = RuleFactory.per_minute()

        await create_algorithm(algorithm).check(storage, "key", rule)
        before = await client.keys()
        frozen_time.shift(2 * WINDOW_MINUTE + 1)
        after = await client.keys()
        await client.aclose()
        await storage.close()

        assert (len(before), len(after)) == (1, 0)


class TestTokenBucket:
    """
    Tests for how long a bucket is remembered and what it reports
    """
    @pytest.mark.asyncio
    async def test_idle_client_does_not_get_a_full_bucket_early(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
    ) -> None:
        rule = RuleFactory.per_day(100)

        allowed = 0
        for burst in range(24):
            frozen_time.move_to(FROZEN_TIME + burst * (WINDOW_HOUR + 1))
            if isinstance(storage, MemoryStorage):
                await storage._cleanup_expired()
            results = [
                await TokenBucketAlgorithm().check(storage,
                                                   "key",
                                                   rule) for _ in range(101)
            ]
            allowed += sum(result.allowed for result in results)

        refilled = 23 * (WINDOW_HOUR + 1) * 100 / WINDOW_DAY
        assert allowed == 100 + int(refilled)

    @pytest.mark.asyncio
    async def test_bucket_is_forgotten_once_it_is_full_again(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
    ) -> None:
        await TokenBucketAlgorithm().check(storage, "key", RuleFactory.per_day())

        frozen_time.shift(WINDOW_DAY + 1)
        if isinstance(storage, MemoryStorage):
            await storage._cleanup_expired()

        assert await storage.get_token_bucket_state("key") is None

    @pytest.mark.asyncio
    async def test_wait_of_less_than_a_second_is_reported(
        self,
        storage: Storage,
    ) -> None:
        settings = RateLimiterSettings(
            ALGORITHM = Algorithm.TOKEN_BUCKET,
            LOG_VIOLATIONS = False,
        )
        limiter = RateLimiter(settings, storage)

        for _ in range(101):
            result = await limiter.check(
                RequestFactory.create(),
                "100/minute",
                raise_on_limit = False,
            )

        assert result.allowed is False
        assert result.reset_after == result.retry_after == pytest.approx(0.6)
        assert "Retry-After" in result.headers

    @pytest.mark.asyncio
    async def test_bucket_of_unknown_size_is_not_reported(self) -> None:
        storage = RedisStorage(url = FAKE_REDIS_URL)
        client = Redis.from_url(FAKE_REDIS_URL)
        bucket = {"tokens": 5, "last_refill": FROZEN_TIME}
        await client.hset("key:bucket", mapping = bucket)
        await client.aclose()

        state = await storage.get_token_bucket_state("key")
        await storage.close()

        assert state is None


class TestBackendsAgree:
    """
    Tests that memory and Redis answer the same requests the same way
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    async def test_same_requests_get_the_same_answers(
        self,
        frozen_time: time_machine.Traveller,
        algorithm: Algorithm,
    ) -> None:
        settings = RateLimiterSettings(ALGORITHM = algorithm, LOG_VIOLATIONS = False)
        in_memory = RateLimiter(settings, MemoryStorage())
        in_redis = RateLimiter(settings, RedisStorage(url = FAKE_REDIS_URL))
        stacks = [
            ("5/minute",
             ),
            ("3/second",
             "8/minute"),
            ("20/hour",
             "4/minute",
             "100/day"),
        ]

        outcomes = set()
        for i in range(600):
            frozen_time.shift(i * 7919 % 101 / 40)
            expected, answer = [
                await limiter.check(
                    RequestFactory.create(),
                    *stacks[i % len(stacks)],
                    raise_on_limit = False,
                ) for limiter in (in_memory, in_redis)
            ]
            assert astuple(answer) == pytest.approx(astuple(expected)), i
            outcomes.add((i % len(stacks), answer.allowed))

        assert len(outcomes) == 2 * len(stacks)


class TestCredentials:
    """
    Tests that the Redis password is not written anywhere
    """
    @pytest.mark.asyncio
    async def test_unavailable_redis_is_logged_without_password(
        self,
        redis_server: FakeServer,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        redis_server.connected = False
        limiter = RateLimiter(
            RateLimiterSettings(
                storage = StorageSettings(REDIS_URL = URL_WITH_PASSWORD)
            )
        )

        with caplog.at_level(logging.WARNING, logger = "fastapi_420"):
            await limiter.init()
        await limiter.close()

        record = json.dumps(caplog.records[0].__dict__, default = str)
        assert "redis.test:6379" in record
        assert PASSWORD not in record

    @pytest.mark.asyncio
    async def test_unavailable_storage_object_is_logged_without_settings(
        self,
        redis_server: FakeServer,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        redis_server.connected = False
        limiter = RateLimiter(storage = RedisStorage(url = URL_WITH_PASSWORD))

        with caplog.at_level(logging.WARNING, logger = "fastapi_420"):
            await limiter.init()
        await limiter.close()

        record = json.dumps(caplog.records[0].__dict__, default = str)
        assert "redis.test:6379" in record
        assert PASSWORD not in record

    @pytest.mark.parametrize(
        ("settings_class",
         "options"),
        [
            (StorageSettings,
             {
                 "REDIS_URL": URL_WITH_A_TYPO
             }),
            (RateLimiterSettings,
             {
                 "storage": {
                     "REDIS_URL": URL_WITH_A_TYPO
                 }
             }),
        ],
        ids = ["storage settings",
               "dict"],
    )
    def test_invalid_url_is_rejected_without_password(
        self,
        settings_class: type[StorageSettings | RateLimiterSettings],
        options: dict[str,
                      Any],
    ) -> None:
        with pytest.raises(ValidationError, match = "REDIS_URL") as exc_info:
            settings_class(**options)

        assert PASSWORD not in str(exc_info.value)

    @pytest.mark.parametrize(
        ("variable",
         "value"),
        [
            ("RATELIMIT_REDIS_URL",
             URL_WITH_A_TYPO),
            ("RATELIMIT_STORAGE",
             json.dumps({"REDIS_URL": URL_WITH_A_TYPO})),
        ],
    )
    def test_invalid_variable_is_rejected_without_password(
        self,
        monkeypatch: pytest.MonkeyPatch,
        variable: str,
        value: str,
    ) -> None:
        monkeypatch.setenv(variable, value)

        with pytest.raises(ValidationError, match = "REDIS_URL") as exc_info:
            RateLimiterSettings()

        assert PASSWORD not in str(exc_info.value)

    def test_other_invalid_setting_does_not_show_the_password(self) -> None:
        with pytest.raises(ValidationError, match = "nonsense") as exc_info:
            RateLimiterSettings(
                DEFAULT_LIMIT = "nonsense",
                storage = {"REDIS_URL": f"redis://:{PASSWORD}@redis"},
            )

        assert PASSWORD not in str(exc_info.value)

    def test_repr_has_no_password(self) -> None:
        settings = StorageSettings(REDIS_URL = URL_WITH_PASSWORD)

        assert PASSWORD not in repr(RedisStorage.from_settings(settings))
        assert PASSWORD not in repr(RateLimiterSettings(storage = settings))
