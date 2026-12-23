"""
ⒸAngelaMos | 2025
types.py

Core type definitions for the rate limiting library

Every enum, dataclass, and Protocol in the library lives here.
This is the foundation layer with zero internal dependencies,
so every other module can import from it without circular issues.
Defines the three algorithm choices, fingerprint levels, defense
modes, and the storage/algorithm/fingerprinter Protocols that
backends must satisfy.

Key exports:
  Algorithm, FingerprintLevel, DefenseMode - behavior enums
  LimitSource - which decorator, dependency or middleware set a limit
  RateLimitResult - frozen result from a limit check
  RateLimitRule - frozen rule with parse() for "100/minute" strings
  FingerprintData - extracted client identity fields
  BudgetOwner - who a request is charged to
  StorageBackend, Fingerprinter, RateLimitAlgorithm - Protocols
"""
# pylint: disable=unnecessary-ellipsis

from __future__ import annotations

from enum import StrEnum
from math import ceil
from dataclasses import dataclass

from typing import (
    TYPE_CHECKING,
    Protocol,
    runtime_checkable,
)

if TYPE_CHECKING:
    from starlette.requests import Request


RETRY_AFTER = "Retry-After"


class Algorithm(StrEnum):
    """
    Rate limiting algorithm selection
    """
    SLIDING_WINDOW = "sliding_window"
    TOKEN_BUCKET = "token_bucket"
    FIXED_WINDOW = "fixed_window"
    LEAKY_BUCKET = "leaky_bucket"


class FingerprintLevel(StrEnum):
    """
    Preset fingerprinting intensity levels
    """
    STRICT = "strict"
    NORMAL = "normal"
    RELAXED = "relaxed"
    CUSTOM = "custom"


class DefenseMode(StrEnum):
    """
    Global circuit breaker defense strategies
    """
    ADAPTIVE = "adaptive"
    LOCKDOWN = "lockdown"
    CHALLENGE = "challenge"
    DISABLED = "disabled"


class StorageType(StrEnum):
    """
    Backend storage type selection
    """
    REDIS = "redis"
    MEMORY = "memory"


class Layer(StrEnum):
    """
    Rate limiting defense layers
    """
    USER = "user"
    ENDPOINT = "endpoint"
    GLOBAL = "global"


class LimitSource(StrEnum):
    """
    Where a limit was declared

    Each source has counters of its own, so two limits on one route do
    not use up each other. Equal limits from one source have the same
    counter, and a request counts in it once.
    """
    CHECK = "check"
    DECORATOR = "decorator"
    DEPENDENCY = "dependency"
    SCOPED = "scoped"
    MIDDLEWARE = "middleware"
    SLOW_DOWN = "slow_down"
    DEFENSE = "defense"


@dataclass(frozen = True, slots = True)
class RateLimitResult:
    """
    Result of a rate limit check operation
    """
    allowed: bool
    limit: int
    remaining: int
    reset_after: float
    retry_after: float | None = None

    @classmethod
    def unlimited(cls) -> RateLimitResult:
        """
        Create the result for a request that no limit was applied to
        """
        return cls(allowed = True, limit = 0, remaining = 0, reset_after = 0)

    @property
    def is_enforced(self) -> bool:
        """
        Check if a limit was applied to the request
        """
        return self.limit > 0

    @property
    def headers(self) -> dict[str, str]:
        """
        Generate IETF draft-compliant rate limit headers

        They hold whole seconds. Rounded down, a client that comes back
        on time would be too early and get rejected again.
        """
        if not self.is_enforced:
            return {}

        hdrs = {
            "RateLimit-Limit": str(self.limit),
            "RateLimit-Remaining": str(max(0,
                                           self.remaining)),
            "RateLimit-Reset": str(ceil(self.reset_after)),
        }
        if self.retry_after is not None:
            hdrs[RETRY_AFTER] = str(max(1, ceil(self.retry_after)))
        return hdrs


@dataclass(frozen = True, slots = True)
class RateLimitRule:
    """
    A single rate limit rule defining requests allowed per time window
    """
    requests: int
    window_seconds: int

    def __post_init__(self) -> None:
        if self.requests <= 0:
            raise ValueError("requests must be positive")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

    @classmethod
    def parse(cls, rule_string: str) -> RateLimitRule:
        """
        Parse rate limit string like '100/minute' or '1000/hour'
        """
        parts = rule_string.strip().lower().split("/")
        if len(parts) != 2:
            raise ValueError(f"Invalid rate limit format: {rule_string}")

        try:
            requests = int(parts[0])
        except ValueError as e:
            raise ValueError(f"Invalid request count: {parts[0]}") from e

        window_map = {
            "second": 1,
            "seconds": 1,
            "sec": 1,
            "s": 1,
            "minute": 60,
            "minutes": 60,
            "min": 60,
            "m": 60,
            "hour": 3600,
            "hours": 3600,
            "hr": 3600,
            "h": 3600,
            "day": 86400,
            "days": 86400,
            "d": 86400,
        }

        window_str = parts[1].strip()
        if window_str not in window_map:
            raise ValueError(f"Unknown time unit: {window_str}")

        return cls(requests = requests, window_seconds = window_map[window_str])

    @property
    def refill_rate(self) -> float:
        """
        Get how many tokens a bucket for this rule gets back per second
        """
        return self.requests / self.window_seconds

    def __str__(self) -> str:
        if self.window_seconds == 1:
            unit = "second"
        elif self.window_seconds == 60:
            unit = "minute"
        elif self.window_seconds == 3600:
            unit = "hour"
        elif self.window_seconds == 86400:
            unit = "day"
        else:
            unit = f"{self.window_seconds}s"
        return f"{self.requests}/{unit}"


@dataclass(slots = True)
class FingerprintData:
    """
    Collected fingerprint data from a request
    """
    ip: str
    ip_normalized: str
    user_agent: str | None = None
    accept_language: str | None = None
    accept_encoding: str | None = None
    headers_hash: str | None = None
    auth_identifier: str | None = None
    tls_fingerprint: str | None = None
    geo_asn: str | None = None
    auth_verified: bool = False

    def to_composite_key(self, level: FingerprintLevel) -> str:
        """
        Generate composite fingerprint key based on level.
        """
        if level == FingerprintLevel.RELAXED:
            components = [self.ip_normalized]
            if self.auth_identifier:
                components.append(self.auth_identifier)
            return ":".join(filter(None, components))

        if level == FingerprintLevel.NORMAL:
            components = [
                self.ip_normalized,
                self.user_agent or "",
                self.auth_identifier or "",
            ]
            return ":".join(components)

        components = [
            self.ip_normalized,
            self.user_agent or "",
            self.accept_language or "",
            self.accept_encoding or "",
            self.headers_hash or "",
            self.auth_identifier or "",
            self.tls_fingerprint or "",
            self.geo_asn or "",
        ]
        return ":".join(components)


@dataclass(frozen = True, slots = True)
class BudgetOwner:
    """
    Who a request is charged to, and how many times a rule they may use
    """
    identifier: str
    multiplier: int = 1


@dataclass(slots = True)
class WindowState:
    """
    State for sliding window counter algorithm
    """
    current_count: int = 0
    previous_count: int = 0
    current_window: int = 0
    window_seconds: int = 60

    def weighted_count(self, elapsed_ratio: float) -> float:
        """
        Calculate weighted count using sliding window interpolation.
        """
        return self.previous_count * (1 - elapsed_ratio) + self.current_count


@dataclass(slots = True)
class TokenBucketState:
    """
    State for token bucket algorithm
    """
    tokens: float
    last_refill: float
    capacity: int
    refill_rate: float


@dataclass(slots = True)
class CircuitState:
    """
    Global circuit breaker state
    """
    is_open: bool = False
    failure_count: int = 0
    last_failure_time: float = 0.0
    total_requests_in_window: int = 0
    open_until: float = 0.0


@dataclass(slots = True)
class DefenseContext:
    """
    Context passed to defense strategies
    """
    fingerprint: FingerprintData
    endpoint: str
    method: str
    is_authenticated: bool = False
    reputation_score: float = 0.0
    request_count_last_minute: int = 0


@dataclass(slots = True)
class RateLimitKey:
    """
    Structured rate limit key components
    """
    prefix: str = "ratelimit"
    version: str = "v1"
    layer: Layer = Layer.USER
    endpoint: str = ""
    identifier: str = ""
    window: int = 0
    source: str = ""
    requests: int = 0

    def build(self) -> str:
        """
        Build the full Redis key string.

        The source and the number of requests are left out when unset
        """
        parts = [self.prefix, self.version, self.layer.value]
        if self.source:
            parts.append(self.source)

        parts += [self.endpoint, self.identifier, str(self.window)]
        if self.requests:
            parts.append(str(self.requests))

        return ":".join(parts)


@runtime_checkable
class StorageBackend(Protocol):
    """
    Protocol for rate limit storage backends

    A backend that cannot answer has to raise StorageError. The limiter
    then uses the memory fallback or follows FAIL_OPEN.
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
        ...

    async def get_window_state(
        self,
        key: str,
        window_seconds: int,
    ) -> WindowState:
        """
        Get current sliding window state
        """
        ...

    async def increment(
        self,
        key: str,
        window_seconds: int,
        limit: int,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Atomically check and increment a sliding window counter
        """
        ...

    async def increment_fixed_window(
        self,
        key: str,
        window_seconds: int,
        limit: int,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Atomically check and increment a counter that restarts at zero
        in every window
        """
        ...

    async def get_token_bucket_state(
        self,
        key: str,
    ) -> TokenBucketState | None:
        """
        Get token bucket state if it exists
        """
        ...

    async def consume_token(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        tokens_to_consume: int = 1,
    ) -> RateLimitResult:
        """
        Attempt to consume tokens from bucket
        """
        ...

    async def close(self) -> None:
        """
        Close storage connections.
        """
        ...

    async def health_check(self) -> bool:
        """
        Check if storage backend is healthy
        """
        ...


@runtime_checkable
class Fingerprinter(Protocol):
    """
    Protocol for request fingerprinting strategies.
    """
    async def extract(self, request: Request) -> FingerprintData:
        """
        Extract fingerprint data from request.
        """
        ...


@runtime_checkable
class RateLimitAlgorithm(Protocol):
    """
    Protocol for rate limiting algorithms
    """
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
