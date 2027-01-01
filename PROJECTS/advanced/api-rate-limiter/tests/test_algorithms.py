"""
ⒸAngelaMos | 2025
test_algorithms.py

Tests for rate limiting algorithms and the factory function

Tests:
  create_algorithm() factory mapping, by enum value and by name
  SlidingWindowAlgorithm - first request, limit enforcement, keys,
    the edge of a window and the worst case within one window length
  TokenBucketAlgorithm - bursting, refill, capacity
  FixedWindowAlgorithm - counting, limit enforcement, keys
  Custom algorithms - what they have to implement, the name that one
    needs if a storage counts for it, and that a limiter can use one
    for requests with one budget and with several
  Cross-algorithm behavioral comparison, on both storage backends
    where the backend matters
"""
from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
import time_machine

from fastapi_420 import limiter as limiter_module
from fastapi_420.algorithms import (
    BaseAlgorithm,
    StorageAlgorithm,
    create_algorithm,
)
from fastapi_420.algorithms.sliding_window import SlidingWindowAlgorithm
from fastapi_420.algorithms.token_bucket import TokenBucketAlgorithm
from fastapi_420.algorithms.fixed_window import FixedWindowAlgorithm
from fastapi_420.config import (
    DefenseSettings,
    FingerprintSettings,
    RateLimiterSettings,
)
from fastapi_420.defense import layers
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import MemoryStorage, Storage
from fastapi_420.types import (
    Algorithm,
    RateLimitResult,
    RateLimitRule,
    StorageBackend,
)

from tests.conftest import (
    ALGORITHMS,
    FROZEN_TIME,
    WINDOW_MINUTE,
    RequestFactory,
    ResultFactory,
    RuleFactory,
)


pytestmark = pytest.mark.usefixtures("frozen_time")


class TestAlgorithmFactory:
    """
    Tests for algorithm factory function
    """
    def test_create_sliding_window(self) -> None:
        algo = create_algorithm(Algorithm.SLIDING_WINDOW)
        assert isinstance(algo, SlidingWindowAlgorithm)

    def test_create_token_bucket(self) -> None:
        algo = create_algorithm(Algorithm.TOKEN_BUCKET)
        assert isinstance(algo, TokenBucketAlgorithm)

    def test_create_fixed_window(self) -> None:
        algo = create_algorithm(Algorithm.FIXED_WINDOW)
        assert isinstance(algo, FixedWindowAlgorithm)

    @pytest.mark.parametrize(
        ("name",
         "algorithm"),
        [
            ("sliding_window",
             SlidingWindowAlgorithm),
            ("token_bucket",
             TokenBucketAlgorithm),
            ("fixed_window",
             FixedWindowAlgorithm),
        ],
    )
    def test_create_from_string(
        self,
        name: str,
        algorithm: type[BaseAlgorithm],
    ) -> None:
        assert type(create_algorithm(name)) is algorithm

    @pytest.mark.parametrize("name", ["leaky_bucket", "SLIDING_WINDOW", ""])
    def test_unknown_name_does_not_create_another_algorithm(self, name: str) -> None:
        with pytest.raises(ValueError, match = "not a valid Algorithm"):
            create_algorithm(name)


class TestSlidingWindowAlgorithm:
    """
    Tests for sliding window counter algorithm
    """
    @pytest.mark.asyncio
    async def test_algorithm_name(self) -> None:
        algo = SlidingWindowAlgorithm()
        assert algo.name == "sliding_window"

    @pytest.mark.asyncio
    async def test_first_request_allowed(self) -> None:
        algo = SlidingWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        result = await algo.check(
            storage = storage,
            key = "test_key",
            rule = rule,
        )

        assert result.allowed is True
        assert result.remaining == 99

        await storage.close()

    @pytest.mark.asyncio
    async def test_multiple_requests(self) -> None:
        algo = SlidingWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        for _i in range(50):
            result = await algo.check(storage, "multi_key", rule)
            assert result.allowed is True

        assert result.remaining == 50

        await storage.close()

    @pytest.mark.asyncio
    async def test_limit_exceeded(self) -> None:
        algo = SlidingWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            result = await algo.check(storage, "limit_key", rule)
            assert result.allowed is True

        result = await algo.check(storage, "limit_key", rule)
        assert result.allowed is False
        assert result.retry_after is not None

        await storage.close()

    @pytest.mark.asyncio
    async def test_different_keys_independent(self) -> None:
        algo = SlidingWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            await algo.check(storage, "key_a", rule)

        result_a = await algo.check(storage, "key_a", rule)
        result_b = await algo.check(storage, "key_b", rule)

        assert result_a.allowed is False
        assert result_b.allowed is True

        await storage.close()

    @pytest.mark.asyncio
    async def test_get_current_usage_empty(self) -> None:
        algo = SlidingWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute()

        usage = await algo.get_current_usage(storage, "empty_key", rule)
        assert usage == 0

        await storage.close()

    @pytest.mark.asyncio
    async def test_explicit_timestamp(self, storage: Storage) -> None:
        algo = SlidingWindowAlgorithm()
        rule = RuleFactory.per_minute(1)

        results = [
            await algo.check(storage,
                             "timestamp_key",
                             rule,
                             timestamp) for timestamp in (0.0, 59.0, 120.0)
        ]

        assert [result.allowed for result in results] == [True, False, True]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("limit",
         "seconds",
         "allowed"),
        [
            (1,
             0.2,
             2),
            (60,
             0.2,
             61),
            (1000,
             1,
             1017),
        ],
    )
    async def test_edge_of_a_window_lets_little_more_than_the_limit_through(
        self,
        limit: int,
        seconds: float,
        allowed: int,
    ) -> None:
        algo, storage = SlidingWindowAlgorithm(), MemoryStorage()
        rule = RuleFactory.per_minute(limit)
        first = FROZEN_TIME - 0.001
        attempts = [first] * limit + [first + seconds] * limit

        results = [
            await algo.check(storage,
                             "edge_key",
                             rule,
                             moment) for moment in attempts
        ]

        assert sum(result.allowed for result in results) == allowed

    @pytest.mark.asyncio
    async def test_well_timed_requests_reach_twice_the_limit(
        self,
        storage: Storage,
    ) -> None:
        algo = SlidingWindowAlgorithm()
        rule = RuleFactory.per_minute(60)
        attempts = [FROZEN_TIME - 0.1] * 60
        attempts += [FROZEN_TIME + step / 2 for step in range(2 * WINDOW_MINUTE)]

        allowed = [
            moment for moment in attempts
            if (await algo.check(storage, "timed_key", rule, moment)).allowed
        ]

        assert len(allowed) == 120
        assert allowed[-1] - allowed[0] < WINDOW_MINUTE


class TestTokenBucketAlgorithm:
    """
    Tests for token bucket algorithm
    """
    @pytest.mark.asyncio
    async def test_algorithm_name(self) -> None:
        algo = TokenBucketAlgorithm()
        assert algo.name == "token_bucket"

    @pytest.mark.asyncio
    async def test_first_request_allowed(self) -> None:
        algo = TokenBucketAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        result = await algo.check(
            storage = storage,
            key = "bucket_test",
            rule = rule,
        )

        assert result.allowed is True
        assert result.remaining == 99

        await storage.close()

    @pytest.mark.asyncio
    async def test_burst_consumption(self) -> None:
        algo = TokenBucketAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 10, window_seconds = WINDOW_MINUTE)

        for i in range(10):
            result = await algo.check(storage, "burst_key", rule)
            assert result.allowed is True
            assert result.remaining == 10 - (i + 1)

        await storage.close()

    @pytest.mark.asyncio
    async def test_bucket_exhausted(self) -> None:
        algo = TokenBucketAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            await algo.check(storage, "exhaust_key", rule)

        result = await algo.check(storage, "exhaust_key", rule)
        assert result.allowed is False

        await storage.close()

    @pytest.mark.asyncio
    async def test_different_keys_independent(self) -> None:
        algo = TokenBucketAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            await algo.check(storage, "bucket_a", rule)

        result_a = await algo.check(storage, "bucket_a", rule)
        result_b = await algo.check(storage, "bucket_b", rule)

        assert result_a.allowed is False
        assert result_b.allowed is True

        await storage.close()

    @pytest.mark.asyncio
    async def test_get_current_usage_empty(self) -> None:
        algo = TokenBucketAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        usage = await algo.get_current_usage(storage, "empty_bucket", rule)
        assert usage == 0

        await storage.close()

    @pytest.mark.asyncio
    async def test_usage_goes_down_while_the_bucket_refills(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
    ) -> None:
        algo = TokenBucketAlgorithm()
        rule = RuleFactory.per_minute(60)
        for _ in range(10):
            await algo.check(storage, "refill_key", rule)

        usage = []
        for seconds in (0, 4, 5.5, 30):
            frozen_time.shift(seconds)
            usage.append(await algo.get_current_usage(storage, "refill_key", rule))

        assert usage == [10, 6, 1, 0]

    @pytest.mark.asyncio
    async def test_explicit_timestamp(self, storage: Storage) -> None:
        algo = TokenBucketAlgorithm()
        rule = RuleFactory.per_minute(1)

        results = [
            await algo.check(storage,
                             "timestamp_bucket",
                             rule,
                             timestamp) for timestamp in (0.0, 59.0, 61.0)
        ]

        assert [result.allowed for result in results] == [True, False, True]


class TestFixedWindowAlgorithm:
    """
    Tests for fixed window counter algorithm
    """
    @pytest.mark.asyncio
    async def test_algorithm_name(self) -> None:
        algo = FixedWindowAlgorithm()
        assert algo.name == "fixed_window"

    @pytest.mark.asyncio
    async def test_first_request_allowed(self) -> None:
        algo = FixedWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        result = await algo.check(
            storage = storage,
            key = "fixed_test",
            rule = rule,
        )

        assert result.allowed is True

        await storage.close()

    @pytest.mark.asyncio
    async def test_multiple_requests(self) -> None:
        algo = FixedWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        for _ in range(50):
            result = await algo.check(storage, "multi_fixed", rule)
            assert result.allowed is True

        await storage.close()

    @pytest.mark.asyncio
    async def test_limit_exceeded(self) -> None:
        algo = FixedWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            result = await algo.check(storage, "limit_fixed", rule)
            assert result.allowed is True

        result = await algo.check(storage, "limit_fixed", rule)
        assert result.allowed is False

        await storage.close()

    @pytest.mark.asyncio
    async def test_different_keys_independent(self) -> None:
        algo = FixedWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for _ in range(5):
            await algo.check(storage, "fixed_a", rule)

        result_a = await algo.check(storage, "fixed_a", rule)
        result_b = await algo.check(storage, "fixed_b", rule)

        assert result_a.allowed is False
        assert result_b.allowed is True

        await storage.close()

    @pytest.mark.asyncio
    async def test_get_current_usage_empty(self) -> None:
        algo = FixedWindowAlgorithm()
        storage = MemoryStorage()
        rule = RuleFactory.per_minute(100)

        usage = await algo.get_current_usage(storage, "empty_fixed", rule)
        assert usage == 0

        await storage.close()

    @pytest.mark.asyncio
    async def test_explicit_timestamp(self, storage: Storage) -> None:
        algo = FixedWindowAlgorithm()
        rule = RuleFactory.per_minute(1)

        results = [
            await algo.check(storage,
                             "timestamp_fixed",
                             rule,
                             timestamp) for timestamp in (0.0, 59.0, 60.0)
        ]

        assert [result.allowed for result in results] == [True, False, True]


class OwnAlgorithm(BaseAlgorithm):
    """
    Algorithm of a user, which implements nothing but the interface
    """
    async def check_all(
        self,
        storage: StorageBackend,
        budgets: dict[str,
                      RateLimitRule],
    ) -> dict[str,
              RateLimitResult]:
        """
        Look at every budget first, and count if all of them have room
        """
        for key, rule in budgets.items():
            window = await storage.get_window_state(key, rule.window_seconds)
            if window.current_count >= rule.requests:
                return dict.fromkeys(budgets, ResultFactory.denied(rule.requests))

        results = {}
        for key, rule in budgets.items():
            results[key] = await storage.increment_fixed_window(
                key,
                rule.window_seconds,
                rule.requests,
            )
        return results


class OwnName(StrEnum):
    """
    Name of an algorithm that no storage backend knows
    """
    GCRA = "gcra"


class TestCustomAlgorithm:
    """
    Tests for an algorithm that the storage backends do not know
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("rules", [["2/minute"], ["2/minute", "100/hour"]])
    @pytest.mark.parametrize(
        "settings",
        [
            {},
            {
                "fingerprint": FingerprintSettings(IP_LIMIT_MULTIPLIER = 4)
            },
            {
                "defense": DefenseSettings(ENABLED = True)
            },
        ],
        ids = ["alone",
               "with other clients at the address",
               "with flood protection"],
    )
    async def test_it_can_limit_requests_with_any_number_of_budgets(
        self,
        monkeypatch: pytest.MonkeyPatch,
        settings: dict[str,
                       Any],
        rules: list[str],
    ) -> None:
        for module in (limiter_module, layers):
            monkeypatch.setattr(module, "create_algorithm", lambda _: OwnAlgorithm())
        limiter = RateLimiter(
            RateLimiterSettings(LOG_VIOLATIONS = False,
                                **settings),
            MemoryStorage(),
        )

        results = [
            await limiter.check(
                RequestFactory.create(),
                *rules,
                raise_on_limit = False,
            ) for _ in range(4)
        ]

        assert [result.allowed for result in results] == [True, True, False, False]

    def test_one_that_cannot_decide_about_several_budgets_is_refused(self) -> None:
        class SingleBudgetAlgorithm(BaseAlgorithm):
            """
            Algorithm that only knows what to do with one budget
            """
            async def check(self, *_: Any) -> RateLimitResult:
                """
                Deny every request
                """
                return ResultFactory.denied()

        with pytest.raises(TypeError, match = "check_all"):
            SingleBudgetAlgorithm()

    @pytest.mark.parametrize("own_name", ["gcra", OwnName.GCRA, "sliding_window"])
    def test_one_that_a_storage_counts_needs_a_name_the_storage_knows(
        self,
        own_name: str,
    ) -> None:
        with pytest.raises(TypeError, match = r"BaseAlgorithm.*check_all\(\)"):

            class GCRAAlgorithm(StorageAlgorithm):
                """
                Algorithm whose name is not a member of Algorithm
                """
                name = own_name

    def test_one_that_a_storage_counts_cannot_do_without_a_name(self) -> None:
        with pytest.raises(TypeError, match = r"BaseAlgorithm.*check_all\(\)"):

            class GCRAAlgorithm(StorageAlgorithm):
                """
                Algorithm that has no name at all
                """

    def test_one_that_extends_an_algorithm_keeps_its_name(self) -> None:
        class PoliteAlgorithm(SlidingWindowAlgorithm):
            """
            Sliding window of a user, who adds something to it
            """

        assert PoliteAlgorithm.name is Algorithm.SLIDING_WINDOW

    @pytest.mark.asyncio
    async def test_storage_does_not_count_like_another_algorithm(
        self,
        storage: Storage,
    ) -> None:
        budgets = {"key": RuleFactory.per_minute()}

        with pytest.raises(KeyError, match = "gcra"):
            await storage.check_all(OwnName.GCRA, budgets)


class TestAlgorithmComparison:
    """
    Comparative tests between algorithms
    """
    @pytest.mark.asyncio
    async def test_all_algorithms_allow_first_request(self) -> None:
        algorithms = [
            SlidingWindowAlgorithm(),
            TokenBucketAlgorithm(),
            FixedWindowAlgorithm(),
        ]
        rule = RuleFactory.per_minute(100)

        for algo in algorithms:
            storage = MemoryStorage()
            result = await algo.check(storage, "compare_key", rule)
            assert result.allowed is True, f"{algo.name} failed first request"
            await storage.close()

    @pytest.mark.asyncio
    async def test_all_algorithms_enforce_limit(self) -> None:
        algorithms = [
            SlidingWindowAlgorithm(),
            TokenBucketAlgorithm(),
            FixedWindowAlgorithm(),
        ]
        rule = RuleFactory.create(requests = 5, window_seconds = WINDOW_MINUTE)

        for algo in algorithms:
            storage = MemoryStorage()
            for _ in range(5):
                await algo.check(storage, "enforce_key", rule)

            result = await algo.check(storage, "enforce_key", rule)
            assert result.allowed is False, f"{algo.name} didn't enforce limit"
            await storage.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    async def test_usage_is_the_number_of_requests(
        self,
        storage: Storage,
        algorithm: Algorithm,
    ) -> None:
        algo = create_algorithm(algorithm)
        rule = RuleFactory.per_minute(100)

        for _ in range(25):
            await algo.check(storage, "usage_key", rule)

        assert await algo.get_current_usage(storage, "usage_key", rule) == 25

    @pytest.mark.asyncio
    async def test_algorithms_have_correct_names(self) -> None:
        assert SlidingWindowAlgorithm().name == Algorithm.SLIDING_WINDOW.value
        assert TokenBucketAlgorithm().name == Algorithm.TOKEN_BUCKET.value
        assert FixedWindowAlgorithm().name == Algorithm.FIXED_WINDOW.value
