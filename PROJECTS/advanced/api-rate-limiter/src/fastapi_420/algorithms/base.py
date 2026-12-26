"""
ⒸAngelaMos | 2025
base.py

Abstract base class for rate limiting algorithms

Defines the interface that all algorithm implementations must
follow: a name property, a check() method that decides whether
a request is allowed, and a get_current_usage() method for
reporting. Each algorithm receives a storage backend and operates
against it, but the base class doesn't care which backend it is.
The limiter calls check_all(), which hands several budgets of a
request to the storage in one call.

Key exports:
  BaseAlgorithm - ABC with name, check(), check_all(),
    get_current_usage()

Connects to:
  fixed_window.py - subclasses BaseAlgorithm
  sliding_window.py - subclasses BaseAlgorithm
  token_bucket.py - subclasses BaseAlgorithm
"""
# pylint: disable=unnecessary-ellipsis

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from fastapi_420.types import Algorithm

if TYPE_CHECKING:
    from fastapi_420.types import RateLimitResult, RateLimitRule, StorageBackend


class BaseAlgorithm(ABC):
    """
    Abstract base class for rate limiting algorithms
    """
    @property
    @abstractmethod
    def name(self) -> str:
        """
        Algorithm name for logging and debugging
        """
        ...

    @abstractmethod
    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Check if request is allowed under rate limit
        """
        ...

    async def check_all(
        self,
        storage: StorageBackend,
        budgets: dict[str,
                      RateLimitRule],
    ) -> dict[str,
              RateLimitResult]:
        """
        Count a request in every budget, or in none if one is used up

        Only several budgets need the storage to decide about all of them
        at once. A single one goes through check(), so that is all an
        algorithm of your own has to implement until you stack its rules.
        """
        if len(budgets) == 1:
            [(key, rule)] = budgets.items()
            return {key: await self.check(storage, key, rule)}

        return await storage.check_all(Algorithm(self.name), budgets)

    @abstractmethod
    async def get_current_usage(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
    ) -> int:
        """
        Get current usage count without incrementing
        """
        ...
