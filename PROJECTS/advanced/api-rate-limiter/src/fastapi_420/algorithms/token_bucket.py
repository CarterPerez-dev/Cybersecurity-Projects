"""
ⒸAngelaMos | 2025
token_bucket.py

Token bucket rate limiting algorithm

Allows controlled bursting up to bucket capacity while enforcing
an average rate over time. Tokens refill at a constant rate, and
each request consumes one token. Good for APIs where occasional
traffic spikes are acceptable as long as the average stays within
bounds. The bucket capacity sets the maximum burst size.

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


class TokenBucketAlgorithm(BaseAlgorithm):
    """
    Token bucket algorithm

    Allows controlled bursting up to bucket capacity while
    enforcing average rate limits. Tokens refill at a constant
    rate and are consumed per request.

    Best for APIs that need burst tolerance with eventual rate enforcement.
    """
    @property
    def name(self) -> str:
        return Algorithm.TOKEN_BUCKET.value

    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,  # noqa: ARG002
    ) -> RateLimitResult:
        """
        Check and consume token using token bucket algorithm
        """
        return await storage.consume_token(
            key = key,
            capacity = rule.requests,
            refill_rate = rule.refill_rate,
            tokens_to_consume = 1,
        )

    async def get_current_usage(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
    ) -> int:
        """
        Get current token count (inverted as usage)

        The stored count is from the last request. What the bucket got
        back since then has to be added, as the next request will do.
        """
        state = await storage.get_token_bucket_state(key = key)

        if state is None:
            return 0

        refilled = (time.time() - state.last_refill) * rule.refill_rate
        return rule.requests - int(min(rule.requests, state.tokens + refilled))
