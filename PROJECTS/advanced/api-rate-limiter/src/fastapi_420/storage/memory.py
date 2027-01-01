"""
ⒸAngelaMos | 2025
memory.py

In-memory storage backend using OrderedDict for LRU eviction

Stores rate limit state in process memory. Implements sliding window
tracking with dual-window weighted interpolation, fixed window
counting, and token bucket with refill-on-access. When max keys is
reached, the least recently used entries get evicted first.

There is no lock. An event loop only switches to another task at an
await, and there is none between looking at a counter and changing
it. Expired entries are removed by the first request after each
cleanup interval. A background task would belong to one event loop,
and only that loop could stop it. A storage that only counts while
Redis is down gets no request afterwards, so the limiter calls
clean_up() on it.

Key exports:
  MemoryStorage - full storage backend with from_settings(),
    check_all(), increment(), increment_fixed_window(),
    consume_token(), clean_up(), close(), health_check()

Connects to:
  base.py - extends BaseStorage
  limiter.py - counts here or uses it as the fallback for Redis
  types.py - imports WindowState, TokenBucketState, StorageType
"""
from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from fastapi_420.storage.base import BaseStorage
from fastapi_420.types import (
    Algorithm,
    RateLimitResult,
    StorageType,
    TokenBucketState,
    WindowState,
)

if TYPE_CHECKING:
    from fastapi_420.config import StorageSettings


type Check = tuple[RateLimitResult, Callable[[], None]]


@dataclass
class WindowEntry:
    """
    Storage entry for sliding window counter
    """
    count: int = 0
    window_start: int = 0
    expires_at: float = 0.0


@dataclass
class MemoryStorage(BaseStorage):
    """
    In memory storage backend for rate limiting

    Safe for the concurrent tasks of an event loop, not for several
    threads. Suitable for single instance deployments, development, and
    as a fallback when Redis is unavailable
    """
    max_keys: int = 100_000
    cleanup_interval: int = 60
    _windows: OrderedDict[str, WindowEntry] = field(default_factory = OrderedDict)
    _buckets: OrderedDict[str, TokenBucketState] = field(default_factory = OrderedDict)
    _next_cleanup: float = field(default = 0.0)

    @classmethod
    def from_settings(cls, settings: StorageSettings) -> MemoryStorage:
        """
        Create storage instance from settings
        """
        return cls(
            max_keys = settings.MEMORY_MAX_KEYS,
            cleanup_interval = settings.MEMORY_CLEANUP_INTERVAL,
        )

    def clean_up(self, now: float | None = None) -> None:
        """
        Remove windows that no longer count and buckets that are full

        Does so once per cleanup interval, however often it is called
        """
        now = now if now is not None else time.time()
        if now < self._next_cleanup:
            return

        self._next_cleanup = now + self.cleanup_interval

        expired_keys = [
            key for key, entry in self._windows.items() if entry.expires_at < now
        ]
        for key in expired_keys:
            del self._windows[key]

        expired_buckets = [
            key for key, state in self._buckets.items()
            if state.last_refill + state.capacity / state.refill_rate < now
        ]
        for key in expired_buckets:
            del self._buckets[key]

    async def get_window_state(
        self,
        key: str,
        window_seconds: int,
    ) -> WindowState:
        """
        Get current sliding window state
        """
        now = time.time()
        current_window = int(now // window_seconds)
        previous_window = current_window - 1

        current_entry = self._windows.get(f"{key}:{current_window}")
        previous_entry = self._windows.get(f"{key}:{previous_window}")

        return WindowState(
            current_count = current_entry.count if current_entry else 0,
            previous_count = previous_entry.count if previous_entry else 0,
            current_window = current_window,
            window_seconds = window_seconds,
        )

    async def get_token_bucket_state(
        self,
        key: str,
    ) -> TokenBucketState | None:
        """
        Get token bucket state if it exists
        """
        return self._buckets.get(key)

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
        Check every counter first and change them only if all allow it
        """
        check: Callable[..., Check] = self._check_sliding_window
        if algorithm is Algorithm.FIXED_WINDOW:
            check = self._check_fixed_window
        elif algorithm is Algorithm.TOKEN_BUCKET:
            check = self._check_token_bucket
        elif algorithm is not Algorithm.SLIDING_WINDOW:
            raise KeyError(algorithm)

        self.clean_up(now)

        results = {}
        commits = []
        for key, numbers in counters.items():
            results[key], commit = check(key, now, *numbers)
            commits.append(commit)

        if all(result.allowed for result in results.values()):
            for commit in commits:
                commit()

        return results

    def _check_sliding_window(
        self,
        key: str,
        now: float,
        limit: int,
        window_seconds: int,
    ) -> Check:
        """
        Weigh the previous window by the part of it that still counts
        """
        previous_key = f"{key}:{int(now // window_seconds) - 1}"
        previous_entry = self._look_up(self._windows, previous_key)
        previous_count = previous_entry.count if previous_entry else 0
        elapsed_ratio = (now % window_seconds) / window_seconds

        return self._check_window(
            key,
            now,
            limit,
            window_seconds,
            previous_count * (1 - elapsed_ratio),
        )

    def _check_fixed_window(
        self,
        key: str,
        now: float,
        limit: int,
        window_seconds: int,
    ) -> Check:
        """
        Start from zero in every window
        """
        return self._check_window(key, now, limit, window_seconds, 0)

    def _check_window(
        self,
        key: str,
        now: float,
        limit: int,
        window_seconds: int,
        carried_over: float,
    ) -> Check:
        """
        Return the result for a request and the call that counts it
        """
        current_window = int(now // window_seconds)
        current_key = f"{key}:{current_window}"

        entry = self._look_up(self._windows, current_key)
        if entry is None:
            entry = WindowEntry(
                window_start = current_window,
                expires_at = now + (window_seconds * 2),
            )

        def count() -> None:
            """
            Add the request to the window
            """
            entry.count += 1
            self._keep(self._windows, current_key, entry)

        weighted_count = int(carried_over + entry.count)
        allowed = weighted_count < limit
        reset_after = window_seconds - (now % window_seconds)

        return RateLimitResult(
            allowed = allowed,
            limit = limit,
            remaining = limit - weighted_count - 1 if allowed else 0,
            reset_after = reset_after,
            retry_after = None if allowed else reset_after,
        ), count

    def _check_token_bucket(
        self,
        key: str,
        now: float,
        capacity: int,
        refill_rate: float,
        tokens_to_consume: int,
    ) -> Check:
        """
        Return the result for a request and the call that takes its tokens
        """
        tokens = float(capacity)
        state = self._look_up(self._buckets, key)
        if state:
            elapsed = now - state.last_refill
            tokens = min(tokens, state.tokens + elapsed * refill_rate)

        allowed = tokens >= tokens_to_consume
        if allowed:
            tokens -= tokens_to_consume
            reset_after = (capacity - tokens) / refill_rate
        else:
            reset_after = (tokens_to_consume - tokens) / refill_rate

        def take() -> None:
            """
            Store the bucket without the tokens of the request
            """
            self._keep(
                self._buckets,
                key,
                TokenBucketState(
                    tokens = tokens,
                    last_refill = now,
                    capacity = capacity,
                    refill_rate = refill_rate,
                ),
            )

        return RateLimitResult(
            allowed = allowed,
            limit = capacity,
            remaining = int(tokens) if allowed else 0,
            reset_after = reset_after,
            retry_after = None if allowed else reset_after,
        ), take

    @staticmethod
    def _look_up[Entry](
        entries: OrderedDict[str,
                             Entry],
        key: str,
    ) -> Entry | None:
        """
        Get an entry and mark it as the most recently used one
        """
        if key in entries:
            entries.move_to_end(key)
        return entries.get(key)

    def _keep[Entry](
        self,
        entries: OrderedDict[str,
                             Entry],
        key: str,
        entry: Entry,
    ) -> None:
        """
        Store an entry and evict the least recently used ones over max_keys
        """
        entries[key] = entry
        while len(entries) > self.max_keys:
            entries.popitem(last = False)

    async def close(self) -> None:
        """
        Forget every counter
        """
        self._windows.clear()
        self._buckets.clear()

    async def health_check(self) -> bool:
        """
        Check if storage is healthy, which memory always is
        """
        return True

    @property
    def storage_type(self) -> StorageType:
        """
        Return storage type identifier
        """
        return StorageType.MEMORY
