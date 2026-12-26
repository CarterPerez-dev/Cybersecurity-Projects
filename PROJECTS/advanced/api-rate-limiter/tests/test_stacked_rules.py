"""
ⒸAngelaMos | 2026
test_stacked_rules.py

Tests for limits made of several rules

A request has to pass every rule, and a request that one rule rejects
must not use up the others. Every test runs on both storage backends.

Tests:
  Rejected requests - cost nothing, one after the other or in parallel
  Clients behind one address - pay nothing for what the address rejects
  Reported result - the rule a client runs into first
"""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
import time_machine

from fastapi_420.config import FingerprintSettings, RateLimiterSettings
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import Storage
from fastapi_420.types import Algorithm

from tests.conftest import (
    ALGORITHMS,
    FROZEN_TIME,
    WINDOW_HOUR,
    WINDOW_MINUTE,
    RequestFactory,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

PARALLEL_REQUESTS = 90


def create_limiter(storage: Storage, **settings: Any) -> RateLimiter:
    """
    Create a limiter that counts in the given storage
    """
    return RateLimiter(
        RateLimiterSettings(LOG_VIOLATIONS = False,
                            **settings),
        storage,
    )


async def count_allowed(
    limiter: RateLimiter,
    attempts: int,
    *rules: str,
    user_agent: str = "client",
) -> int:
    """
    Send requests one after the other and count how many pass
    """
    results = [
        await limiter.check(
            RequestFactory.create(headers = {"user-agent": user_agent}),
            *rules,
            raise_on_limit = False,
        ) for _ in range(attempts)
    ]
    return sum(result.allowed for result in results)


class TestRejectedRequests:
    """
    Tests that a rejected request costs nothing
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    @pytest.mark.parametrize(
        "rules",
        [["3/minute",
          "10/hour"],
         ["10/hour",
          "3/minute"]],
        ids = ["short rule first",
               "long rule first"],
    )
    async def test_requests_over_the_short_rule_do_not_use_up_the_long_one(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
        algorithm: Algorithm,
        rules: list[str],
    ) -> None:
        limiter = create_limiter(storage, ALGORITHM = algorithm)

        allowed = []
        for minute in (0, 2):
            frozen_time.move_to(FROZEN_TIME + minute * WINDOW_MINUTE)
            allowed.append(await count_allowed(limiter, 10, *rules))

        assert allowed == [3, 3]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    @pytest.mark.parametrize(
        "rules",
        [["7/minute",
          "20/hour"],
         ["20/hour",
          "7/minute"]],
        ids = ["short rule first",
               "long rule first"],
    )
    async def test_parallel_requests_do_not_use_up_the_long_rule(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
        algorithm: Algorithm,
        rules: list[str],
    ) -> None:
        limiter = create_limiter(storage, ALGORITHM = algorithm)

        allowed = []
        for minute in (0, 2):
            frozen_time.move_to(FROZEN_TIME + minute * WINDOW_MINUTE)
            requests = [
                count_allowed(limiter,
                              1,
                              *rules) for _ in range(PARALLEL_REQUESTS)
            ]
            allowed.append(sum(await asyncio.gather(*requests)))

        assert allowed == [7, 7]

    @pytest.mark.asyncio
    async def test_client_does_not_pay_for_what_its_address_rejects(
        self,
        storage: Storage,
        frozen_time: time_machine.Traveller,
    ) -> None:
        limiter = create_limiter(
            storage,
            ALGORITHM = Algorithm.TOKEN_BUCKET,
            fingerprint = FingerprintSettings(IP_LIMIT_MULTIPLIER = 2),
        )
        rule = "5/minute"
        for neighbour in ("first", "second"):
            await count_allowed(limiter, 5, rule, user_agent = neighbour)

        during = await count_allowed(limiter, 5, rule, user_agent = "third")
        frozen_time.shift(WINDOW_MINUTE / 2)
        after = await count_allowed(limiter, 10, rule, user_agent = "third")

        assert (during, after) == (0, 5)

    @pytest.mark.asyncio
    async def test_a_rule_given_twice_counts_once(self, storage: Storage) -> None:
        limiter = create_limiter(storage)

        assert await count_allowed(limiter, 10, "5/minute", "5/min") == 5


class TestReportedResult:
    """
    Tests for which rule the headers of a response describe
    """
    @pytest.mark.asyncio
    async def test_default_rules_report_the_one_reached_first(
        self,
        storage: Storage,
    ) -> None:
        limiter = create_limiter(storage)

        for _ in range(99):
            result = await limiter.check(RequestFactory.create())

        assert (result.limit, result.remaining) == (100, 1)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "rules",
        [["5/minute",
          "5/hour"],
         ["5/hour",
          "5/minute"]],
        ids = ["short rule first",
               "long rule first"],
    )
    async def test_equal_rules_report_the_one_that_lasts_longer(
        self,
        storage: Storage,
        rules: list[str],
    ) -> None:
        limiter = create_limiter(storage)

        result = await limiter.check(RequestFactory.create(), *rules)

        assert (result.remaining, result.reset_after) == (4, WINDOW_HOUR)
