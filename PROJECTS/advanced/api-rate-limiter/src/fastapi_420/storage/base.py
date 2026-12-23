"""
ⒸAngelaMos | 2026
base.py

Abstract base class for storage backends

A request can have several budgets, one for every rule and owner. If
one of them is used up the request is rejected, and then it must not
be counted in the others. That takes one decision about all of them,
because other requests are counted between two separate steps. Each
backend makes that decision in _count().

Key exports:
  BaseStorage - ABC with check_all() for several budgets, and
    increment(), increment_fixed_window(), consume_token() for one

Connects to:
  types.py - imports Algorithm, RateLimitResult, RateLimitRule
  memory.py - subclasses BaseStorage
  redis_backend.py - subclasses BaseStorage
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from fastapi_420.types import Algorithm

if TYPE_CHECKING:
    from collections.abc import Mapping

    from fastapi_420.types import RateLimitResult, RateLimitRule


class BaseStorage(ABC):
    """
    Abstract base class for storage backends
    """
    @abstractmethod
    async def _count(
        self,
        algorithm: Algorithm,
        counters: Mapping[str,
                          tuple[float,
                                ...]],
        now: float,
    ) -> dict[str,
              RateLimitResult]:
        """
        Atomically count a request in every counter, or in none if one
        is full

        The numbers of a counter are its limit and its window in
        seconds. For a token bucket they are the capacity, the tokens
        it gets back per second and the tokens the request takes
        """

    async def check_all(
        self,
        algorithm: Algorithm,
        budgets: dict[str,
                      RateLimitRule],
    ) -> dict[str,
              RateLimitResult]:
        """
        Atomically count a request in every budget, or in none if one
        is used up
        """
        counters: dict[str, tuple[float, ...]] = {}
        for key, rule in budgets.items():
            if algorithm is Algorithm.TOKEN_BUCKET:
                counters[key] = (rule.requests, rule.refill_rate, 1)
            else:
                counters[key] = (rule.requests, rule.window_seconds)

        return await self._count(algorithm, counters, time.time())

    async def increment(
        self,
        key: str,
        window_seconds: int,
        limit: int,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Atomically check and increment counter using sliding window algorithm
        """
        now = timestamp if timestamp is not None else time.time()
        counter = {key: (limit, window_seconds)}

        return (await self._count(Algorithm.SLIDING_WINDOW, counter, now))[key]

    async def increment_fixed_window(
        self,
        key: str,
        window_seconds: int,
        limit: int,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Atomically check and increment counter using fixed window algorithm
        """
        now = timestamp if timestamp is not None else time.time()
        counter = {key: (limit, window_seconds)}

        return (await self._count(Algorithm.FIXED_WINDOW, counter, now))[key]

    async def consume_token(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        tokens_to_consume: int = 1,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Attempt to consume tokens from bucket atomically
        """
        now = timestamp if timestamp is not None else time.time()
        counter = {key: (capacity, refill_rate, tokens_to_consume)}

        return (await self._count(Algorithm.TOKEN_BUCKET, counter, now))[key]
