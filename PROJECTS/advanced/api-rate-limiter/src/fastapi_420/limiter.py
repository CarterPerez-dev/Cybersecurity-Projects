"""
ⒸAngelaMos | 2025
limiter.py

Main RateLimiter class that orchestrates the library

This is the central entry point. RateLimiter wires together the
storage backend, algorithm, and fingerprinter on init(), then
exposes two ways to enforce limits: a limit() decorator for
routes and a check() method for manual use. Counts each request
per method and route template, per source of the limit, and per
owner of the budget, and in the defense layers if they are enabled.
HEAD counts as GET.

The limiter takes a StorageError for an outage. It then counts in
memory or follows FAIL_OPEN, and leaves the storage alone until the
retry interval is over. That way an outage delays one request per
interval instead of all of them.

A StorageBusyError says that the storage works and has no connection
left. Then the request is rejected, whatever the settings say about an
outage. Counted in memory it would open a second budget, and allowed
without counting, every limit could be passed by sending enough
requests at once.

What cannot work is found early. A new limiter logs the settings that
have no effect, and the decorator refuses an endpoint that does not
get the request, or gets a WebSocket in its place.

Key exports:
  RateLimiter - main class with init(), close(), limit(),
    check(), and settings/is_initialized properties

Connects to:
  budgets.py - finds who pays for a request, builds the budgets and
    charges them
  config.py - reads RateLimiterSettings via get_settings()
  defense/__init__.py - uses CircuitBreaker and LayeredDefense
  endpoints.py - finds the method and the route template that a request
    counts as, and the name of its route in ENDPOINT_LIMITS
  exceptions.py - raises EnhanceYourCalm and ConfigurationError,
    catches StorageError
  algorithms/__init__.py - calls create_algorithm()
  fingerprinting/__init__.py - uses CompositeFingerprinter
  storage/__init__.py - calls create_storage(), uses MemoryStorage
"""

from __future__ import annotations

import time
import inspect
import logging
import functools
from annotationlib import Format
from types import UnionType
from typing import (
    Any,
    ParamSpec,
    TypeVar,
    TYPE_CHECKING,
    get_args,
    get_origin,
    get_protocol_members,
    get_type_hints,
)
from collections.abc import Awaitable, Callable

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.websockets import WebSocket

from fastapi_420.algorithms import (
    create_algorithm,
)
from fastapi_420.budgets import (
    budget_owners,
    build_budgets,
    charge,
    tightest,
)
from fastapi_420.config import (
    RateLimiterSettings,
    get_settings,
)
from fastapi_420.defense import (
    CircuitBreaker,
    LayeredDefense,
    LayerResult,
)
from fastapi_420.endpoints import (
    counted_method,
    key_methods,
    route_template,
    whole_name,
)
from fastapi_420.exceptions import (
    ConfigurationError,
    EnhanceYourCalm,
    StorageBusyError,
    StorageConnectionError,
    StorageError,
)
from fastapi_420.fingerprinting import (
    CompositeFingerprinter,
)
from fastapi_420.storage import (
    MemoryStorage,
    RedisStorage,
    create_storage,
)
from fastapi_420.types import (
    BudgetOwner,
    DefenseMode,
    Layer,
    LimitSource,
    RateLimitResult,
    RateLimitRule,
    StorageBackend,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from fastapi_420.algorithms.base import BaseAlgorithm
    from fastapi_420.types import FingerprintData


logger = logging.getLogger("fastapi_420")

P = ParamSpec("P")
R = TypeVar("R")


class RateLimiter:
    """
    Main rate limiter class for FastAPI applications

    Usage:
        limiter = RateLimiter()

        @app.get("/api/data")
        @limiter.limit("100/minute", "1000/hour")
        async def get_data(request: Request):
            return {"data": "value"}
    """
    def __init__(
        self,
        settings: RateLimiterSettings | None = None,
        storage: StorageBackend | None = None,
    ) -> None:
        if storage is not None:
            _require_every_method(storage)

        self._settings = settings or get_settings()
        self._storage = storage
        self._fallback_storage: MemoryStorage | None = None
        self._retry_storage_at = 0.0
        self._report_busy_at = 0.0
        self._algorithm: BaseAlgorithm | None = None
        self._fingerprinter: CompositeFingerprinter | None = None
        self._circuit_breaker: CircuitBreaker | None = None
        self._initialized = False

        if not self._settings.ENABLED:
            logger.warning("Rate limiter is disabled, all requests are allowed")
        else:
            self._check_defense()
            self._warn_about_unused_settings()

    def _check_defense(self) -> None:
        """
        Refuse flood protection that would add up several apps

        Every app has the same KEY_PREFIX until it sets one. On a Redis
        they share, a flood on one of them would lock out the users of all
        """
        defense = self._settings.defense
        counts_in_redis = isinstance(self._storage, RedisStorage)
        if self._storage is None:
            counts_in_redis = self._settings.storage.REDIS_URL is not None

        if defense.ENABLED and counts_in_redis and not self._settings.has_own_prefix:
            raise ConfigurationError(
                "flood protection in Redis needs a KEY_PREFIX, such as the name of "
                "this app. Without one, all apps on this Redis share its limits, "
                "and a flood on any of them locks out the users of all"
            )

    def _warn_about_unused_settings(self) -> None:
        """
        Log the settings that have no effect because another one is missing

        A storage that the app has passed needs no REDIS_URL
        """
        settings = self._settings
        for_redis = settings.storage.unused if self._storage is None else []

        for reason, unused in (
            ("Each worker counts for itself without a REDIS_URL", for_redis),
            ("All users count as anonymous without a JWT_SECRET",
             settings.fingerprint.unused),
            ("Clients behind one address share a budget without an IP_LIMIT_MULTIPLIER",
             settings.fingerprint.unused_components),
            ("Flood protection is off without ENABLED=True", settings.defense.unused),
        ):
            if unused:
                logger.warning(
                    "%s, so these settings have no effect: %s",
                    reason,
                    ", ".join(unused),
                )

    async def init(self) -> None:
        """
        Initialize storage, algorithm, and fingerprinter

        Raises StorageConnectionError if Redis is down and neither the
        memory fallback nor FAIL_OPEN covers for it. A disabled limiter
        needs no storage, so it can start while Redis is down
        """
        if not self._settings.ENABLED or self._initialized:
            return

        self._set_up()

        if isinstance(self._storage, RedisStorage):
            try:
                await self._storage.connect()
            except StorageConnectionError as error:
                self._start_outage(error)
                if not (self._fallback_storage or self._settings.FAIL_OPEN):
                    self._initialized = False
                    raise

    def _set_up(self) -> None:
        """
        Create what the limiter consists of, without contacting Redis
        """
        if self._storage is None:
            self._storage = create_storage(self._settings.storage)

        if self._settings.storage.FALLBACK_TO_MEMORY:
            self._fallback_storage = MemoryStorage.from_settings(self._settings.storage)

        self._algorithm = create_algorithm(self._settings.ALGORITHM)
        self._fingerprinter = CompositeFingerprinter.from_settings(
            self._settings.fingerprint
        )

        defense = self._settings.defense
        if defense.ENABLED and defense.MODE != DefenseMode.DISABLED:
            self._circuit_breaker = CircuitBreaker.from_settings(self._settings)

        self._initialized = True
        logger.info(
            "Rate limiter initialized",
            extra = {
                "algorithm": self._settings.ALGORITHM.value,
                "storage": type(self._storage).__name__,
                "fingerprint_level": self._settings.fingerprint.LEVEL.value,
                "defense": defense.ENABLED,
            },
        )

    async def close(self) -> None:
        """
        Close storage connections

        The limiter is closed afterwards, even if its storage failed to be
        """
        try:
            if self._storage:
                await self._storage.close()
        finally:
            if self._fallback_storage:
                await self._fallback_storage.close()

            self._retry_storage_at = 0.0
            self._initialized = False

    def limit(
        self,
        *rules: str,
        key_func: Callable[[Request],
                           str] | None = None,
    ) -> Callable[[Callable[P,
                            R]],
                  Callable[P,
                           R]]:
        """
        Decorator to apply rate limits to an endpoint

        Raises ConfigurationError if the endpoint does not take the
        Request, because then the limit could not be enforced

        Args:
            rules: Rate limit strings like "100/minute", "1000/hour",
                DEFAULT_LIMITS if there are none
            key_func: Optional custom function to generate rate limit key
        """
        parsed_rules = [RateLimitRule.parse(rule) for rule in rules]

        def decorator(func: Callable[P, R]) -> Callable[P, R]:
            """
            Wrap an endpoint, or refuse one that could not be limited
            """
            if inspect.isgeneratorfunction(func) or inspect.isasyncgenfunction(func):
                raise ConfigurationError(
                    f"{func.__qualname__} yields its response, and that starts "
                    "before the decorator could reject the request. Use "
                    "Depends(RateLimitDep(...)) for this route"
                )

            types = _get_parameter_types(func)
            if WebSocket in types:
                raise ConfigurationError(
                    f"{getattr(func, '__qualname__', func)} takes a WebSocket, and "
                    "only HTTP requests can be limited. Limit the route on which a "
                    "client gets what it needs to connect, or limit new connections "
                    "in the proxy in front of the app"
                )

            missing_request = (
                f"{getattr(func, '__qualname__', func)} does not get the request, "
                "so the decorator cannot tell whom to limit. Give it a parameter "
                "request: Request, or use Depends(RateLimitDep(...)) for this route"
            )
            if not any(map(_may_be_request, types)):
                raise ConfigurationError(missing_request)

            @functools.wraps(func)
            async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                """
                Check the limit, then call the endpoint
                """
                if self._settings.ENABLED:
                    request = self._extract_request(args, kwargs)
                    if request is None:
                        raise ConfigurationError(missing_request)

                    await self._check_rate_limits(
                        request = request,
                        rules = parsed_rules,
                        source = LimitSource.DECORATOR,
                        key_func = key_func,
                        declared_by = wrapper,
                    )

                return await _call_endpoint(func, *args, **kwargs)  # type: ignore[no-any-return]

            return wrapper  # type: ignore[return-value]

        return decorator

    async def check(
        self,
        request: Request,
        *rules: str | RateLimitRule,
        key_func: Callable[[Request],
                           str] | None = None,
        raise_on_limit: bool = True,
        source: LimitSource = LimitSource.CHECK,
        scope: str | None = None,
        declared_by: object | None = None,
    ) -> RateLimitResult:
        """
        Manually check rate limit without decorator

        A rule is text like "5/minute", or was parsed from it before.
        Returns the result of the strictest (most restrictive) rule.
        Checks with a different source never share a counter. Neither
        do two routes, unless their checks name the same scope.

        Every call counts. A limit that belongs to a route, such as a
        dependency, passes itself as declared_by. Then two equal limits
        count the same request only once
        """
        return await self._check_rate_limits(
            request = request,
            rules = [RateLimitRule.parse(rule) for rule in rules],
            source = source,
            key_func = key_func,
            raise_on_limit = raise_on_limit,
            scope = scope,
            declared_by = declared_by,
        )

    async def _check_rate_limits(
        self,
        request: Request,
        rules: list[RateLimitRule],
        source: LimitSource,
        key_func: Callable[[Request],
                           str] | None = None,
        raise_on_limit: bool = True,
        scope: str | None = None,
        declared_by: object | None = None,
    ) -> RateLimitResult:
        """
        Check all rules and return/raise for the most restrictive failure
        """
        if not self._settings.ENABLED:
            return RateLimitResult.unlimited()

        if not self._initialized:
            self._set_up()

        rules = rules or self._settings.get_default_rules()
        endpoint = self._get_endpoint(request)
        fingerprint = await self._fingerprinter.extract(request)  # type: ignore[union-attr]
        if key_func:
            owners = [BudgetOwner(key_func(request))]
        else:
            owners = budget_owners(fingerprint, self._settings)

        verdict = await self._ask_storage(
            functools.partial(
                self._count,
                request,
                fingerprint,
                endpoint,
                rules,
                build_budgets(
                    owners,
                    rules,
                    scope or endpoint,
                    source,
                    self._settings,
                ),
                source,
                declared_by,
            )
        )
        result = verdict.result

        if result.allowed:
            return result

        if self._settings.LOG_VIOLATIONS:
            logger.warning(
                "Rate limit exceeded",
                extra = {
                    "layer": verdict.layer.value,
                    "endpoint": endpoint,
                    "identifier": owners[0].identifier[: 16],
                    "remaining": result.remaining,
                    "reset_after": result.reset_after,
                },
            )

        if raise_on_limit:
            raise EnhanceYourCalm(
                result = result,
                message = self._settings.HTTP_420_MESSAGE,
                detail = verdict.detail or self._settings.HTTP_420_DETAIL,
                include_headers = self._settings.INCLUDE_HEADERS,
            )

        return result

    async def _count(
        self,
        request: Request,
        fingerprint: FingerprintData,
        endpoint: str,
        rules: list[RateLimitRule],
        budgets: dict[str,
                      RateLimitRule],
        source: LimitSource,
        declared_by: object | None,
        storage: StorageBackend,
    ) -> LayerResult:
        """
        Count a request, unless a budget or a defense layer rejects it
        """
        if self._settings.defense.ENABLED:
            defense = LayeredDefense(storage, self._settings, self._circuit_breaker)
            return await defense.evaluate(
                request,
                fingerprint,
                endpoint,
                rules,
                budgets,
                source,
                self._list_keys(request),
                declared_by,
            )

        results = await charge(
            request,
            declared_by,
            budgets,
            self._algorithm,  # type: ignore[arg-type]
            storage,
        )
        return LayerResult(Layer.USER, tightest(results.values()))

    async def _ask_storage(
        self,
        count: Callable[[StorageBackend],
                        Awaitable[LayerResult]],
    ) -> LayerResult:
        """
        Count in the first storage that works, or reject the request if
        that one is too busy

        A rejection by the open circuit does not end an outage, because
        the storage was not asked. Afterwards the memory fallback keeps
        what it has counted until that expires. Emptied right away, it
        would open new budgets in the next outage
        """
        failure: StorageError | None = None

        for storage in self._usable_storages():
            try:
                verdict = await count(storage)
            except StorageBusyError as error:
                self._report_busy(error)
                return LayerResult.overloaded(error.waited)
            except StorageError as error:
                self._start_outage(error)
                failure = error
                continue

            if storage is self._storage and verdict.layer is not Layer.GLOBAL:
                self._end_outage()
                if self._fallback_storage:
                    self._fallback_storage.clean_up()
            return verdict

        if self._settings.FAIL_OPEN:
            return LayerResult(Layer.USER, RateLimitResult.unlimited())

        raise StorageError(operation = "check") from failure

    def _usable_storages(self) -> Iterator[StorageBackend]:
        """
        List where a request can be counted, the memory fallback last

        During an outage the storage is left out. Once per retry interval
        one request tries it, while the others still go around it
        """
        now = time.monotonic()
        if now >= self._retry_storage_at:
            if self._retry_storage_at:
                self._retry_storage_at = now + self._retry_interval
            yield self._storage  # type: ignore[misc]

        if self._fallback_storage:
            yield self._fallback_storage

    def _start_outage(self, error: StorageError) -> None:
        """
        Leave the storage alone for the retry interval
        """
        if not self._retry_storage_at:
            if self._fallback_storage:
                consequence = "counting in memory"
            elif self._settings.FAIL_OPEN:
                consequence = "allowing all requests"
            else:
                consequence = "rejecting all requests"

            logger.warning(
                "Rate limit storage is unavailable, %s: %s",
                consequence,
                error.original_error or error,
                extra = self._describe(error),
            )

        self._retry_storage_at = time.monotonic() + self._retry_interval

    def _end_outage(self) -> None:
        """
        Use the storage for every request again
        """
        if self._retry_storage_at:
            logger.info("Rate limit storage is available again")
            self._retry_storage_at = 0.0

    def _report_busy(self, error: StorageBusyError) -> None:
        """
        Log that requests are rejected for want of a connection, once per
        retry interval
        """
        now = time.monotonic()
        if now < self._report_busy_at:
            return

        self._report_busy_at = now + self._retry_interval
        logger.warning(
            "Rate limit storage is too busy, rejecting requests that cannot be "
            "counted: %s. REDIS_MAX_CONNECTIONS is too low or Redis is too slow",
            error.original_error,
            extra = self._describe(error),
        )

    def _describe(self, error: StorageError) -> dict[str, Any]:
        """
        Collect what the log should say about a failure of the storage
        """
        address = getattr(self._storage, "address", None)
        return {"redis_address": address, **error.details}

    @property
    def _retry_interval(self) -> float:
        """
        Get how long an unavailable storage is left alone
        """
        return self._settings.storage.REDIS_RETRY_INTERVAL

    def _extract_request(
        self,
        args: tuple[Any,
                    ...],
        kwargs: dict[str,
                     Any],
    ) -> Request | None:
        """
        Extract Request object from function arguments
        """
        for arg in args:
            if isinstance(arg, Request):
                return arg

        for value in kwargs.values():
            if isinstance(value, Request):
                return value

        return None

    def _get_endpoint(self, request: Request) -> str:
        """
        Get endpoint identifier from request
        """
        return f"{counted_method(request)}:{route_template(request)}"

    def _list_keys(self, request: Request) -> list[str]:
        """
        List the keys that an endpoint can have in ENDPOINT_LIMITS, the one
        with the method that was sent first
        """
        name = whole_name(request)
        return [f"{method}:{name}" for method in key_methods(request)]

    @property
    def settings(self) -> RateLimiterSettings:
        """
        Get current settings
        """
        return self._settings

    @property
    def is_initialized(self) -> bool:
        """
        Check if limiter is initialized
        """
        return self._initialized


def _require_every_method(storage: StorageBackend) -> None:
    """
    Raise ConfigurationError if a storage backend lacks a method

    Which methods are called depends on the limit. An app would start
    without one of them, and then fail on requests to some routes
    """
    missing = [
        name for name in sorted(get_protocol_members(StorageBackend))
        if not hasattr(storage, name)
    ]
    if missing:
        raise ConfigurationError(
            f"{type(storage).__name__} is not a StorageBackend, because it has no "
            f"{', '.join(missing)}"
        )


def _get_parameter_types(func: Callable[..., Any]) -> list[Any]:
    """
    List the types of the parameters of a function, Any if one has none
    """
    types = get_type_hints(func, format = Format.FORWARDREF)
    signature = inspect.signature(func, annotation_format = Format.FORWARDREF)
    return [types.get(name, Any) for name in signature.parameters]


def _may_be_request(annotation: Any) -> bool:
    """
    Check if a value of this type could be a Request

    A parameter without a type could be anything, and so could one whose
    type does not exist yet. Only the call can tell in these cases
    """
    if isinstance(annotation, UnionType):
        return any(map(_may_be_request, get_args(annotation)))

    kind = get_origin(annotation) or annotation
    if annotation is Any or not isinstance(kind, type):
        return True
    return kind in Request.__mro__ or Request in kind.__mro__


async def _call_endpoint(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """
    Call an endpoint without blocking the event loop

    A plain def runs in a worker thread, like in FastAPI. It can also be
    another decorator, which returns the coroutine of an async endpoint
    """
    if any(map(inspect.iscoroutinefunction, (func, inspect.unwrap(func)))):
        return await func(*args, **kwargs)

    response = await run_in_threadpool(func, *args, **kwargs)
    return await response if inspect.isawaitable(response) else response
