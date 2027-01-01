"""
ⒸAngelaMos | 2025
base.py

Abstract base classes for rate limiting algorithms

The limiter only needs one thing from an algorithm, check_all():
count a request in all of its budgets, or in none if one is used up.
An algorithm of your own implements that and nothing else. A request
has several budgets as soon as rules are stacked, IP_LIMIT_MULTIPLIER
is above 1 or flood protection is on, so an algorithm that can only
decide about one of them at a time is refused when it is created.

The three algorithms of the library leave the counting to the storage,
which knows them by name. What they have in common is in
StorageAlgorithm. It refuses a subclass whose name is not a member of
Algorithm.

Key exports:
  BaseAlgorithm - ABC with check_all()
  StorageAlgorithm - ABC for algorithms the storages know, with name,
    check() for a single budget and get_current_usage() for reporting

Connects to:
  budgets.py - calls check_all()
  fixed_window.py - subclasses StorageAlgorithm
  sliding_window.py - subclasses StorageAlgorithm
  token_bucket.py - subclasses StorageAlgorithm
  types.py - imports Algorithm
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, ClassVar

from fastapi_420.types import Algorithm

if TYPE_CHECKING:
    from fastapi_420.types import RateLimitResult, RateLimitRule, StorageBackend


class BaseAlgorithm(ABC):
    """
    Abstract base class for rate limiting algorithms
    """
    @abstractmethod
    async def check_all(
        self,
        storage: StorageBackend,
        budgets: dict[str,
                      RateLimitRule],
    ) -> dict[str,
              RateLimitResult]:
        """
        Count a request in every budget, or in none if one is used up
        """


class StorageAlgorithm(BaseAlgorithm):
    """
    Algorithm that every storage backend knows how to count
    """
    name: ClassVar[Algorithm]

    def __init_subclass__(cls, **options: Any) -> None:
        """
        Refuse an algorithm whose name the storages do not know

        They only look at the name if a request has several budgets, so
        it would work until somebody adds a second rule
        """
        super().__init_subclass__(**options)
        if not isinstance(getattr(cls, "name", None), Algorithm):
            raise TypeError(
                f"{cls.__name__} needs a name that is a member of Algorithm, because "
                "the storages count by it. To count without their help, subclass "
                "BaseAlgorithm and implement check_all()"
            )

    @abstractmethod
    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Count a request in a single budget
        """

    async def check_all(
        self,
        storage: StorageBackend,
        budgets: dict[str,
                      RateLimitRule],
    ) -> dict[str,
              RateLimitResult]:
        """
        Let the storage decide about several budgets in one step
        """
        if len(budgets) == 1:
            [(key, rule)] = budgets.items()
            return {key: await self.check(storage, key, rule)}

        return await storage.check_all(self.name, budgets)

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
