"""
ⒸAngelaMos | 2025
middleware.py

ASGI middleware for automatic rate limiting across all routes

Two middleware classes for different throttling strategies.
RateLimitMiddleware applies hard limits and returns HTTP 420
when exceeded, with support for path inclusion/exclusion lists
and path-specific limit overrides. SlowDownMiddleware takes a
softer approach, adding progressive delays to responses as
clients approach their limit instead of blocking them outright.

Several limits can apply to one request. If one of them rejects it,
the headers have to describe that one, or the client would retry at
the wrong time. So a middleware leaves a response alone that already
says when to retry.

Key exports:
  RateLimitMiddleware - hard blocking with HTTP 420 responses
  SlowDownMiddleware - gradual throttling via response delays

Connects to:
  endpoints.py - looks for the app with find_app() and compares paths
    with is_below()
  exceptions.py - catches EnhanceYourCalm
  limiter.py - imports RateLimiter
  types.py - imports LimitSource, RETRY_AFTER
"""

from __future__ import annotations

import re
import logging
import asyncio
from abc import ABC
from typing import (
    TYPE_CHECKING,
)
from collections.abc import Callable

from fastapi.exception_handlers import http_exception_handler
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from fastapi_420.endpoints import find_app, is_below
from fastapi_420.exceptions import EnhanceYourCalm
from fastapi_420.limiter import RateLimiter
from fastapi_420.types import RETRY_AFTER, LimitSource

if TYPE_CHECKING:
    from starlette.types import ASGIApp, Receive, Scope, Send

    from fastapi_420.types import RateLimitResult


logger = logging.getLogger("fastapi_420")

HEALTH_PATHS = {"/health", "/healthz", "/ready", "/metrics"}


class _LimiterMiddleware(BaseHTTPMiddleware, ABC):
    """
    Middleware that knows the routes of the app it was added to

    app.add_middleware() has the app announce itself first. Wrapping
    the app by hand puts the middleware in front of that, so it does
    the same for the app. Other middleware can be in between.
    """
    def __init__(self, app: ASGIApp, limiter: RateLimiter) -> None:
        super().__init__(app)
        self.limiter = limiter
        self._has_warned = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        wrapped_app = find_app(self.app)
        if wrapped_app:
            scope["app"] = wrapped_app
        elif "app" not in scope and not self._has_warned:
            self._has_warned = True
            logger.warning(
                "%s does not see the routes of the app it wraps: every URL has a "
                "limit of its own, so a client gets a new one with every value of a "
                "path parameter. Use app.add_middleware() instead",
                type(self).__name__,
            )
        await super().__call__(scope, receive, send)

    def _describes_limit(self, response: Response) -> bool:
        """
        Check if the headers of a response should describe this limit
        """
        is_rejected = RETRY_AFTER in response.headers
        return self.limiter.settings.INCLUDE_HEADERS and not is_rejected


class RateLimitMiddleware(_LimiterMiddleware):
    """
    ASGI middleware for automatic rate limiting on all routes

    Usage:
        from fastapi import FastAPI
        from fastapi_420.middleware import RateLimitMiddleware
        from fastapi_420.limiter import RateLimiter

        app = FastAPI()
        limiter = RateLimiter()

        app.add_middleware(
            RateLimitMiddleware,
            limiter=limiter,
            default_limit="100/minute",
        )
    """
    def __init__(
        self,
        app: ASGIApp,
        limiter: RateLimiter,
        default_limit: str | None = None,
        exclude_paths: list[str] | None = None,
        exclude_patterns: list[str] | None = None,
        include_paths: list[str] | None = None,
        path_limits: dict[str,
                          str] | None = None,
        key_func: Callable[[Request],
                           str] | None = None,
    ) -> None:
        super().__init__(app, limiter)
        self.default_limit = default_limit or limiter.settings.DEFAULT_LIMIT
        self.exclude_paths = HEALTH_PATHS | set(exclude_paths or [])
        self.exclude_patterns = [re.compile(p) for p in (exclude_patterns or [])]
        self.include_paths = set(include_paths) if include_paths else None
        self.path_limits = path_limits or {}
        self.key_func = key_func

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[type-arg]
        """
        Process request and apply rate limiting
        """
        if not await self._should_limit(request):
            return await call_next(request)  # type: ignore[no-any-return]

        limit = self._get_limit_for_path(request.scope["path"])
        try:
            result = await self.limiter.check(
                request,
                limit,
                key_func = self.key_func,
                source = LimitSource.MIDDLEWARE,
                declared_by = self,
            )
        except EnhanceYourCalm as exc:
            return await http_exception_handler(request, exc)

        response = await call_next(request)

        if self._describes_limit(response):
            response.headers.update(result.headers)

        return response  # type: ignore[no-any-return]

    async def _should_limit(self, request: Request) -> bool:
        """
        Determine if request should be rate limited

        Goes by the path the router matches. request.url drops parts
        of it, which would let /health%0A pass for /health.
        """
        path = request.scope["path"]

        if path in self.exclude_paths:
            return False

        for pattern in self.exclude_patterns:
            if pattern.match(path):
                return False

        return self.include_paths is None or any(
            is_below(path,
                     included) for included in self.include_paths
        )

    def _get_limit_for_path(self, path: str) -> str:
        """
        Get rate limit for specific path

        The longest prefix wins, because it is the most specific one
        """
        prefixes = [prefix for prefix in self.path_limits if is_below(path, prefix)]
        if prefixes:
            return self.path_limits[max(prefixes, key = len)]

        return self.default_limit


class SlowDownMiddleware(_LimiterMiddleware):
    """
    Alternative middleware that adds delays instead of blocking

    Useful for gradual throttling rather than hard limits. The last
    requests before the threshold wait delay_increment longer each,
    and from the threshold on every request waits max_delay_seconds.
    """
    def __init__(
        self,
        app: ASGIApp,
        limiter: RateLimiter,
        threshold_limit: str = "50/minute",
        max_delay_seconds: float = 5.0,
        delay_increment: float = 0.5,
    ) -> None:
        super().__init__(app, limiter)
        self.threshold_limit = threshold_limit
        self.max_delay_seconds = max_delay_seconds
        self.delay_increment = delay_increment

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[type-arg]
        """
        Process request with potential delays
        """
        if request.scope["path"] in HEALTH_PATHS:
            return await call_next(request)  # type: ignore[no-any-return]

        result = await self.limiter.check(
            request,
            self.threshold_limit,
            raise_on_limit = False,
            source = LimitSource.SLOW_DOWN,
            declared_by = self,
        )

        delay = self._get_delay(result)
        if delay:
            await asyncio.sleep(delay)

        response = await call_next(request)

        if self._describes_limit(response):
            for header_name, header_value in result.headers.items():
                if header_name != RETRY_AFTER:
                    response.headers.setdefault(header_name, header_value)

        return response  # type: ignore[no-any-return]

    def _get_delay(self, result: RateLimitResult) -> float:
        """
        Get how long a request waits

        A threshold can be too small to get from nothing to the maximum
        in steps of delay_increment. Then the steps are larger, because
        otherwise even the first request of a client would wait.
        """
        if not result.is_enforced:
            return 0

        steps = max(1, result.limit - 1)
        step = max(self.delay_increment, self.max_delay_seconds / steps)
        return max(0, self.max_delay_seconds - step * result.remaining)
