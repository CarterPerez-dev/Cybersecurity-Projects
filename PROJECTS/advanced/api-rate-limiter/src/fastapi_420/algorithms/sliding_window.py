"""
ⒸAngelaMos | 2025
sliding_window.py

Sliding window counter rate limiting algorithm

The recommended default for production. Uses weighted interpolation
between two adjacent fixed windows to approximate a true sliding
window. Gets O(1) memory per client (just two counters) compared
to O(n) for a sorted-set sliding log. No burst is larger than the
limit, which fixed windows cannot promise at their edges. But the
formula assumes that requests arrive evenly, so a client that
times them can get up to twice the limit through in one window
length.

Connects to:
  base.py - extends BaseAlgorithm
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from fastapi_420.algorithms.base import BaseAlgorithm
from fastapi_420.types import Algorithm

if TYPE_CHECKING:
    from fastapi_420.types import RateLimitResult, RateLimitRule, StorageBackend


class SlidingWindowAlgorithm(BaseAlgorithm):
    """
    Sliding window counter algorithm

    The recommended default for production rate limiting.
    Uses weighted interpolation between two fixed windows to
    approximate a true sliding window with O(1) memory per client.
    """
    @property
    def name(self) -> str:
        return Algorithm.SLIDING_WINDOW.value

    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Check and increment counter using sliding window algorithm
        """
        return await storage.increment(
            key = key,
            window_seconds = rule.window_seconds,
            limit = rule.requests,
            timestamp = timestamp,
        )

    async def get_current_usage(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
    ) -> int:
        """
        Get current weighted usage count without incrementing
        """
        now = time.time()
        elapsed_ratio = (now % rule.window_seconds) / rule.window_seconds

        state = await storage.get_window_state(
            key = key,
            window_seconds = rule.window_seconds,
        )

        return int(state.weighted_count(elapsed_ratio))
