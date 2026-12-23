"""
ⒸAngelaMos | 2025
layers.py

Three-layer defense system for graduated rate limiting

Layer 1 is per-user per-endpoint (individual abuse). Layer 2 is
per-endpoint global (endpoint-level flood). Layer 3 is the global
circuit breaker (full API DDoS). Layer 3 comes first, because an
open circuit rejects a request without asking the storage. Layers 1
and 2 are decided in one step, so a request that one of them rejects
does not use up the other. Defense modes decide who passes an open
circuit: adaptive mode lets authenticated users through, lockdown
mode known-good and authenticated clients. Only a token whose
signature was checked makes a user authenticated, and nobody is
known-good without an explicit reputation score.

Key exports:
  LayerResult - what the layers decided about a request
  LayeredDefense - orchestrates all three layers via evaluate(),
    and via check_all_layers() for use without a RateLimiter, which
    leaves storage failures to the caller

Connects to:
  budgets.py - builds the budgets of layer 1 and 2 and charges them
  circuit_breaker.py - uses CircuitBreaker for layer 3
  exceptions.py - raises EnhanceYourCalm on rejection
  limiter.py - calls evaluate() if the defense is enabled
  types.py - imports DefenseContext, DefenseMode, Layer, others
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from fastapi_420.algorithms import create_algorithm
from fastapi_420.budgets import (
    budget_owners,
    build_budgets,
    charge,
    tightest,
)
from fastapi_420.exceptions import EnhanceYourCalm
from fastapi_420.types import (
    BudgetOwner,
    DefenseContext,
    DefenseMode,
    FingerprintData,
    Layer,
    LimitSource,
    RateLimitResult,
    RateLimitRule,
)

if TYPE_CHECKING:
    from starlette.requests import Request

    from fastapi_420.config import RateLimiterSettings
    from fastapi_420.defense.circuit_breaker import CircuitBreaker
    from fastapi_420.types import StorageBackend


logger = logging.getLogger("fastapi_420")

EVERYONE = "global"
HEAVY_LOAD_DETAIL = "API is under heavy load. Please try again later."
PASSED_CIRCUITS = "fastapi_420.passed_circuits"


@dataclass
class LayerResult:
    """
    What the layers decided, and which one is responsible
    """
    layer: Layer
    result: RateLimitResult
    detail: str | None = None

    @property
    def allowed(self) -> bool:
        """
        Check if the request may go on
        """
        return self.result.allowed


class LayeredDefense:
    """
    Three-layer defense system for comprehensive rate limiting

    Layer 1: Per-User Per-Endpoint (granular)
    Layer 2: Per-Endpoint Global (endpoint protection)
    Layer 3: Global Circuit Breaker (DDoS protection)
    """
    def __init__(
        self,
        storage: StorageBackend,
        settings: RateLimiterSettings,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._storage = storage
        self._settings = settings
        self._circuit_breaker = circuit_breaker
        self._algorithm = create_algorithm(settings.ALGORITHM)

    async def check_all_layers(
        self,
        request: Request,
        fingerprint: FingerprintData,
        endpoint: str,
        rules: list[RateLimitRule],
    ) -> RateLimitResult:
        """
        Count a request, or raise EnhanceYourCalm if a layer rejects it

        Without rules, DEFAULT_LIMITS apply. If the storage fails, this
        raises StorageError and leaves the decision to the caller. Only a
        RateLimiter follows FAIL_OPEN and FALLBACK_TO_MEMORY.
        """
        if not self._settings.ENABLED:
            return RateLimitResult.unlimited()

        rules = rules or self._settings.get_default_rules()
        verdict = await self.evaluate(
            request = request,
            fingerprint = fingerprint,
            endpoint = endpoint,
            rules = rules,
            budgets = build_budgets(
                budget_owners(fingerprint,
                              self._settings),
                rules,
                endpoint,
                LimitSource.DEFENSE,
                self._settings,
            ),
            source = LimitSource.DEFENSE,
        )

        if not verdict.allowed:
            self._log_violation(verdict, request, fingerprint, endpoint)
            raise EnhanceYourCalm(
                result = verdict.result,
                message = self._settings.HTTP_420_MESSAGE,
                detail = verdict.detail or self._settings.HTTP_420_DETAIL,
                include_headers = self._settings.INCLUDE_HEADERS,
            )

        return verdict.result

    async def evaluate(
        self,
        request: Request,
        fingerprint: FingerprintData,
        endpoint: str,
        rules: list[RateLimitRule],
        budgets: dict[str,
                      RateLimitRule],
        source: LimitSource,
        declared_by: object | None = None,
    ) -> LayerResult:
        """
        Count a request in every layer, or in none if one rejects it

        The budgets are those of layer 1. They can span several routes,
        while layer 2 counts what each endpoint gets.

        An open circuit is the exception. It rejects the request before
        the budgets are looked at, and the requests it lets through stay
        counted, because it measures the load and not what is served.
        """
        rejection = await self._check_circuit(
            request,
            DefenseContext(
                fingerprint = fingerprint,
                endpoint = endpoint,
                method = request.method,
                is_authenticated = fingerprint.auth_verified,
            ),
        )
        if rejection:
            return rejection

        everyone = build_budgets(
            [BudgetOwner(EVERYONE,
                         self._settings.defense.ENDPOINT_LIMIT_MULTIPLIER)],
            self._settings.endpoint_limits.get(endpoint,
                                               rules),
            endpoint,
            source,
            self._settings,
            Layer.ENDPOINT,
        )
        results = await charge(
            request,
            declared_by,
            budgets | everyone,
            self._algorithm,
            self._storage,
        )

        user_result = tightest([results[key] for key in budgets])
        if user_result.allowed:
            endpoint_result = tightest([results[key] for key in everyone])
            if not endpoint_result.allowed:
                return LayerResult(Layer.ENDPOINT, endpoint_result)

        return LayerResult(Layer.USER, user_result)

    async def _check_circuit(
        self,
        request: Request,
        context: DefenseContext,
    ) -> LayerResult | None:
        """
        Return a rejection if the circuit is open for this client

        A route can have several limits, and each of them asks. Only the
        first one counts the request.
        """
        breaker = self._circuit_breaker
        if breaker is None:
            return None

        passed = request.scope.setdefault(PASSED_CIRCUITS, set())
        if breaker.counter_key in passed:
            return None

        if await breaker.check(self._storage):
            await breaker.record_request(self._storage)
        elif not self._should_bypass_circuit(context):
            open_for = breaker.open_for
            return LayerResult(
                Layer.GLOBAL,
                RateLimitResult(
                    allowed = False,
                    limit = breaker.threshold,
                    remaining = 0,
                    reset_after = open_for,
                    retry_after = open_for,
                ),
                HEAVY_LOAD_DETAIL,
            )

        passed.add(breaker.counter_key)
        return None

    def _should_bypass_circuit(self, context: DefenseContext) -> bool:
        """
        Determine if request should bypass open circuit
        """
        mode = self._settings.defense.MODE

        if mode == DefenseMode.DISABLED:
            return True

        if mode == DefenseMode.LOCKDOWN:
            if self._settings.defense.LOCKDOWN_ALLOW_AUTHENTICATED and context.is_authenticated:
                return True

            return self._settings.defense.LOCKDOWN_ALLOW_KNOWN_GOOD and context.reputation_score >= 0.9

        if mode == DefenseMode.ADAPTIVE:
            return bool(context.is_authenticated)

        return False

    def _log_violation(
        self,
        verdict: LayerResult,
        request: Request,
        fingerprint: FingerprintData,
        endpoint: str,
    ) -> None:
        """
        Log rate limit violation
        """
        if not self._settings.LOG_VIOLATIONS:
            return

        logger.warning(
            "Rate limit exceeded",
            extra = {
                "layer": verdict.layer.value,
                "endpoint": endpoint,
                "method": request.method,
                "is_authenticated": fingerprint.auth_verified,
                "remaining": verdict.result.remaining,
                "reset_after": verdict.result.reset_after,
            },
        )
