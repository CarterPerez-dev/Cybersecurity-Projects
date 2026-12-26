"""
ⒸAngelaMos | 2025
circuit_breaker.py

Global circuit breaker for API-wide DDoS protection

Tracks total request volume across all clients. When the count
reaches a threshold within a time window, the circuit opens and
blocks all incoming requests until a recovery period passes, and at
least until that window ends, because its count cannot go down.
Then the count of the current window decides again: if it is full as
well, the circuit stays open, and otherwise it closes and normal
traffic resumes. There is no half-open state, because the breaker
trips on volume and a few trial requests would say nothing about
that.

The count is in the storage, so workers that share a Redis add up.
Whether the circuit is open is decided and remembered by each
process, which is why a rejection costs no storage call.

Key exports:
  CircuitBreaker - tracks state with check(), record_request(),
    reset(), and exposes is_open, open_for and current_state. Built
    from settings via from_settings() classmethod

Connects to:
  config.py - reads RateLimiterSettings (TYPE_CHECKING)
  types.py - imports CircuitState, DefenseMode, Layer, RateLimitKey
"""

from __future__ import annotations

import time
import logging
from dataclasses import (
    field,
    dataclass,
)
from typing import TYPE_CHECKING

from fastapi_420.types import CircuitState, DefenseMode, Layer, RateLimitKey

if TYPE_CHECKING:
    from fastapi_420.config import RateLimiterSettings
    from fastapi_420.types import StorageBackend


logger = logging.getLogger("fastapi_420")


@dataclass
class CircuitBreaker:
    """
    Global circuit breaker for API-wide protection

    When request volume exceeds threshold, the circuit opens
    and applies configured defense strategy.
    """
    threshold: int = 10000
    window_seconds: int = 60
    recovery_time: int = 30
    defense_mode: DefenseMode = DefenseMode.ADAPTIVE
    counter_key: str = "circuit:global:requests"

    _state: CircuitState = field(default_factory = CircuitState)

    @classmethod
    def from_settings(cls, settings: RateLimiterSettings) -> CircuitBreaker:
        """
        Create a circuit breaker from settings

        Apps that share a Redis have different key prefixes, and a flood
        on one of them does not open the circuit of the others
        """
        defense = settings.defense
        return cls(
            threshold = defense.CIRCUIT_THRESHOLD,
            window_seconds = defense.CIRCUIT_WINDOW,
            recovery_time = defense.CIRCUIT_RECOVERY_TIME,
            defense_mode = defense.MODE,
            counter_key = RateLimitKey(
                prefix = settings.KEY_PREFIX,
                version = settings.KEY_VERSION,
                layer = Layer.GLOBAL,
                endpoint = "circuit",
                identifier = "requests",
                window = defense.CIRCUIT_WINDOW,
            ).build(),
        )

    async def check(self, storage: StorageBackend) -> bool:
        """
        Check if circuit is allowing requests

        Returns True if requests should be allowed. Requests are not held
        up while one of them waits for the count, so another one may have
        opened the circuit by the time it arrives.
        """
        if self.open_for > 0:
            return False

        window = await storage.get_window_state(
            key = self.counter_key,
            window_seconds = self.window_seconds,
        )
        if self.open_for > 0:
            return False

        self._state.total_requests_in_window = window.current_count
        if window.current_count >= self.threshold:
            self._trip((window.current_window + 1) * self.window_seconds)
            return False

        if self._state.is_open:
            self._state.is_open = False
            logger.info("Circuit breaker closed")
        return True

    async def record_request(self, storage: StorageBackend) -> None:
        """
        Record a request in the circuit breaker counter
        """
        await storage.increment_fixed_window(
            key = self.counter_key,
            window_seconds = self.window_seconds,
            limit = self.threshold,
        )

    def _trip(self, window_end: float) -> None:
        """
        Trip the circuit breaker
        """
        now = time.time()
        self._state.is_open = True
        self._state.last_failure_time = now
        self._state.open_until = max(now + self.recovery_time, window_end)
        self._state.failure_count += 1

        logger.warning(
            "Circuit breaker tripped",
            extra = {
                "threshold": self.threshold,
                "total_requests": self._state.total_requests_in_window,
                "defense_mode": self.defense_mode.value,
            },
        )

    async def reset(self) -> None:
        """
        Reset circuit breaker to closed state
        """
        self._state = CircuitState()
        logger.info("Circuit breaker reset to closed state")

    @property
    def is_open(self) -> bool:
        """
        Check if circuit is open
        """
        return self._state.is_open

    @property
    def open_for(self) -> float:
        """
        Get how many seconds are left until the count decides again
        """
        return max(0.0, self._state.open_until - time.time())

    @property
    def current_state(self) -> CircuitState:
        """
        Get current circuit state
        """
        return self._state
