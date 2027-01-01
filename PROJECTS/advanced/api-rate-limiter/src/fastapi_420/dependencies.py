"""
ⒸAngelaMos | 2025
dependencies.py

FastAPI dependency injection integration for rate limiting

Provides three patterns for wiring rate limits into FastAPI routes.
RateLimitDep is a callable class you pass to Depends() for
per-route limits. create_rate_limit_dep() is a factory that
builds those callables. ScopedRateLimiter groups endpoints by
prefix (like "/auth") with shared limits, and single endpoints can
have rules of their own. Also provides a global limiter singleton
via set_global_limiter() and get_limiter().

Rules are parsed and checked when a limit is created. A mistake in
one stops the app when it starts, not the first request it applies to.

Key exports:
  RateLimitDep - callable dependency for per-route limits
  create_rate_limit_dep() - factory for RateLimitDep instances
  ScopedRateLimiter - per-prefix endpoint group limiter
  set_global_limiter() / get_limiter() - singleton management
  require_rate_limit() - simple dependency using defaults

Connects to:
  endpoints.py - lists the paths and methods a key in endpoint_rules can
    have for a route, and finds the group of a prefix
  limiter.py - imports RateLimiter
  options.py - parses rules, and refuses prefixes and keys that cannot
    match
  types.py - imports LimitSource, RateLimitResult, RateLimitRule
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Annotated
from collections.abc import Callable
from itertools import product

from fastapi import Depends, Request

from fastapi_420.endpoints import find_group, key_methods, route_names
from fastapi_420.limiter import RateLimiter
from fastapi_420.options import parse_rules, require_endpoint, require_prefix
from fastapi_420.types import LimitSource, RateLimitResult, RateLimitRule

if TYPE_CHECKING:
    from collections.abc import Sequence


_global_limiter: RateLimiter | None = None


def set_global_limiter(limiter: RateLimiter) -> None:
    """
    Set the global rate limiter instance for dependency injection
    """
    global _global_limiter  # pylint: disable=global-statement
    _global_limiter = limiter


def get_limiter() -> RateLimiter:
    """
    Get the global rate limiter instance
    """
    if _global_limiter is None:
        raise RuntimeError(
            "No global rate limiter. Call set_global_limiter() when the app starts, "
            "or pass one yourself, as in RateLimitDep(..., limiter=limiter)"
        )
    return _global_limiter


class RateLimitDep:
    """
    FastAPI dependency for rate limiting

    Usage:
        @app.get("/api/data", dependencies=[Depends(RateLimitDep("100/minute"))])
        async def get_data():
            return {"data": "value"}

        # Or with result access:
        @app.get("/api/data")
        async def get_data(limit_result: Annotated[RateLimitResult, Depends(RateLimitDep("100/minute"))]):
            return {"remaining": limit_result.remaining}
    """
    def __init__(
        self,
        *rules: str,
        limiter: RateLimiter | None = None,
        key_func: Callable[[Request],
                           str] | None = None,
    ) -> None:
        self.rules = [RateLimitRule.parse(rule) for rule in rules]
        self._limiter = limiter
        self.key_func = key_func

    @property
    def limiter(self) -> RateLimiter:
        """
        Get limiter instance
        """
        if self._limiter is not None:
            return self._limiter
        return get_limiter()

    async def __call__(self, request: Request) -> RateLimitResult:
        """
        Check rate limit and return result
        """
        return await self.limiter.check(
            request,
            *self.rules,
            key_func = self.key_func,
            raise_on_limit = True,
            source = LimitSource.DEPENDENCY,
            declared_by = self,
        )


def create_rate_limit_dep(
    *rules: str,
    limiter: RateLimiter | None = None,
    key_func: Callable[[Request],
                       str] | None = None,
) -> RateLimitDep:
    """
    Factory function to create rate limit dependency

    Usage:
        rate_limit = create_rate_limit_dep("100/minute", "1000/hour")

        @app.get("/api/data", dependencies=[Depends(rate_limit)])
        async def get_data():
            return {"data": "value"}
    """
    return RateLimitDep(*rules, limiter = limiter, key_func = key_func)


LimiterDep = Annotated[RateLimiter, Depends(get_limiter)]


async def require_rate_limit(
    request: Request,
    limiter: LimiterDep,
) -> RateLimitResult:
    """
    Dependency that applies default rate limits

    Usage:
        @app.get("/api/data")
        async def get_data(
            limit_result: Annotated[RateLimitResult, Depends(require_rate_limit)]
        ):
            return {"remaining": limit_result.remaining}
    """
    return await limiter.check(
        request,
        raise_on_limit = True,
        source = LimitSource.DEPENDENCY,
        declared_by = require_rate_limit,
    )


class ScopedRateLimiter:
    """
    Rate limiter scoped to specific endpoints or route groups

    The routes below the prefix share default_rules, so a client gets
    no more by spreading its requests over them. A route with rules of
    its own in endpoint_rules counts for itself, and so does a route
    outside of the prefix. Without a prefix, every route does.

    The keys of endpoint_rules are "METHOD:/path", where the path is
    the template of the route. A key for one concrete path wins over it.
    The path of a mounted app and a root path can stand in front, here
    and in the prefix, but do not have to. If several keys fit, the one
    that names more of the route wins. A key for GET also applies to
    HEAD, unless there is one for HEAD with the same path.

    Raises ConfigurationError for a prefix or a key in a form that no
    request can match, and for an empty list of rules. The default rules
    would apply in their place, and nobody would notice.

    Usage:
        api_limiter = ScopedRateLimiter(
            prefix="/api/v1",
            default_rules=["100/minute"],
            endpoint_rules={
                "POST:/api/v1/upload": ["10/minute"],
                "POST:/api/v1/users/{user_id}/reset": ["5/minute"],
            }
        )

        @app.post("/api/v1/upload", dependencies=[Depends(api_limiter)])
        async def upload():
            return {"status": "ok"}
    """
    def __init__(
        self,
        prefix: str = "",
        default_rules: list[str] | None = None,
        endpoint_rules: dict[str,
                             list[str]] | None = None,
        limiter: RateLimiter | None = None,
    ) -> None:
        if prefix:
            require_prefix(prefix)

        self.prefix = prefix
        self.default_rules: list[RateLimitRule] | None = None
        self.endpoint_rules: dict[str, list[RateLimitRule]] = {}
        self._limiter = limiter

        if default_rules is not None:
            self.default_rules = parse_rules("default_rules", default_rules)

        for endpoint, rules in (endpoint_rules or {}).items():
            require_endpoint("endpoint_rules", endpoint)
            self.endpoint_rules[endpoint] = parse_rules(
                f"endpoint_rules[{endpoint!r}]",
                rules,
            )

    @property
    def limiter(self) -> RateLimiter:
        """
        Get limiter instance
        """
        if self._limiter is not None:
            return self._limiter
        return get_limiter()

    async def __call__(self, request: Request) -> RateLimitResult:
        """
        Apply appropriate rate limit based on endpoint
        """
        limiter = self.limiter
        rules: Sequence[str | RateLimitRule] | None = self._find_rules(request)
        group = None
        if rules is None:
            rules = self.default_rules or [limiter.settings.DEFAULT_LIMIT]
            group = find_group(request, self.prefix) if self.prefix else None

        return await limiter.check(
            request,
            *rules,
            raise_on_limit = True,
            source = LimitSource.SCOPED,
            scope = group,
            declared_by = self,
        )

    def _find_rules(self, request: Request) -> list[RateLimitRule] | None:
        """
        Find the rules of the key that names the most of a route

        The path decides first, and then the method that was sent wins over
        the one it counts as. A line break at the end of the path does not
        count, because an older Starlette serves the same route with it
        """
        for name, method in product(route_names(request), key_methods(request)):
            endpoint = f"{method}:{name}".removesuffix("\n")
            if endpoint in self.endpoint_rules:
                return self.endpoint_rules[endpoint]
        return None
