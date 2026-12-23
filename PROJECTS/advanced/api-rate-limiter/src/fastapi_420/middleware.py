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

Limits are parsed and paths are checked when a middleware is created.
After app.add_middleware() that happens when the app starts.

Health checks have no limit, unless one of the options names their
path.

Both only see HTTP requests. Starlette hands a WebSocket connection
past them to the app.

Key exports:
  RateLimitMiddleware - hard blocking with HTTP 420 responses
  SlowDownMiddleware - gradual throttling via response delays

Connects to:
  endpoints.py - looks for the app with find_app(), and compares the
    options with request_paths() by find_entry()
  exceptions.py - catches EnhanceYourCalm
  limiter.py - imports RateLimiter
  options.py - parses limits, refuses paths that cannot match, and logs
    those that a pattern excludes
  types.py - imports LimitSource, RETRY_AFTER
"""

from __future__ import annotations

import asyncio
import logging
import operator
from abc import ABC
from typing import (
    TYPE_CHECKING,
)
from collections.abc import Callable

from fastapi.exception_handlers import http_exception_handler
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from fastapi_420.endpoints import find_app, find_entry, request_paths
from fastapi_420.exceptions import EnhanceYourCalm
from fastapi_420.limiter import RateLimiter
from fastapi_420.options import (
    compile_patterns,
    parse_limit,
    parse_paths,
    warn_about_excluded,
)
from fastapi_420.types import RETRY_AFTER, LimitSource

if TYPE_CHECKING:
    import re
    from collections.abc import Sequence

    from starlette.types import ASGIApp, Receive, Scope, Send

    from fastapi_420.endpoints import RequestPath
    from fastapi_420.types import RateLimitResult, RateLimitRule


logger = logging.getLogger("fastapi_420")

HEALTH_PATHS = {"/health", "/healthz", "/ready", "/metrics"}


class _LimiterMiddleware(BaseHTTPMiddleware, ABC):
    """
    Middleware that knows the routes of the app it was added to

    app.add_middleware() has the app announce itself and its root path
    first. Wrapping the app by hand puts the middleware in front of
    that, so it does the same for the app. Other middleware can be in
    between
    """
    def __init__(self, app: ASGIApp, limiter: RateLimiter) -> None:
        super().__init__(app)
        self.limiter = limiter
        self._has_warned = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        wrapped_app = find_app(self.app, Starlette)
        if wrapped_app:
            scope["app"] = wrapped_app
            if root_path := getattr(wrapped_app, "root_path", ""):
                scope["root_path"] = root_path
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
        exclude_patterns: Sequence[str | re.Pattern[str]] | None = None,
        include_paths: list[str] | None = None,
        path_limits: dict[str,
                          str] | None = None,
        key_func: Callable[[Request],
                           str] | None = None,
    ) -> None:
        super().__init__(app, limiter)
        path_limits = path_limits or {}
        parse_paths("path_limits", path_limits)

        self.default_limit = parse_limit(
            "default_limit",
            limiter.settings.DEFAULT_LIMIT if default_limit is None else default_limit,
        )
        self.path_limits = {
            path: parse_limit(f"path_limits[{path!r}]",
                              limit)
            for path, limit in path_limits.items()
        }
        self.include_paths = parse_paths("include_paths", include_paths or []) or None
        self.exclude_paths = parse_paths("exclude_paths", exclude_paths or [])
        self.exclude_patterns = compile_patterns(
            "exclude_patterns",
            exclude_patterns or [],
        )
        warn_about_excluded("path_limits", self.path_limits, self.exclude_patterns)
        warn_about_excluded(
            "include_paths",
            self.include_paths or [],
            self.exclude_patterns,
        )
        self.key_func = key_func

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[type-arg]
        """
        Process request and apply rate limiting
        """
        limit = self._find_limit(request_paths(request))
        if limit is None:
            return await call_next(request)  # type: ignore[no-any-return]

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

    def _find_limit(self, paths: list[RequestPath]) -> RateLimitRule | None:
        """
        Find the limit for the path of a request, or None if it has none

        What a client writes in place of the parameter of a mount must not
        lead to a higher limit or to none. So path_limits and exclude_paths
        do not see it. include_paths does, because a path that fits there
        can add a limit and never remove one. A pattern can fit everything
        except for some paths, so it is only asked about one path, the one
        in this app, and as it was sent.

        In place of the parameter of a route, all options see what was
        sent. Otherwise none of them could name a path of /{path:path}
        """
        own_path = paths[-1].sent
        if any(pattern.match(own_path) for pattern in self.exclude_patterns):
            return None

        names = [path.fixed for path in paths]
        sent_names = [path.sent for path in paths]
        limited = find_entry(self.path_limits, names)
        included = find_entry(self.include_paths or (), sent_names)
        if self.include_paths and not included:
            return None

        left_out = [entry.left_out for entry in (limited, included) if entry]
        excluded = find_entry(self.exclude_paths, names, operator.eq)
        if excluded and not any(less < excluded.left_out for less in left_out):
            return None

        has_own_entry = any(at_the_end == 0 for at_the_end, _ in left_out)
        if own_path in HEALTH_PATHS and not has_own_entry:
            return None

        return self.path_limits[limited.text] if limited else self.default_limit


class SlowDownMiddleware(_LimiterMiddleware):
    """
    Alternative middleware that adds delays instead of blocking

    Useful for gradual throttling rather than hard limits. The last
    requests before the threshold wait delay_increment longer each,
    and from the threshold on every request waits max_delay_seconds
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
        self.threshold_limit = parse_limit("threshold_limit", threshold_limit)
        self.max_delay_seconds = max_delay_seconds
        self.delay_increment = delay_increment

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[type-arg]
        """
        Process request with potential delays
        """
        if request_paths(request)[-1].sent in HEALTH_PATHS:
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
        otherwise even the first request of a client would wait
        """
        if not result.is_enforced:
            return 0

        steps = max(1, result.limit - 1)
        step = max(self.delay_increment, self.max_delay_seconds / steps)
        return max(0, self.max_delay_seconds - step * result.remaining)
