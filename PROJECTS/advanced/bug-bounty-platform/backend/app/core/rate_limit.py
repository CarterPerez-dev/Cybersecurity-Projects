"""
ⒸAngelaMos | 2025
rate_limit.py
"""

import contextlib
from typing import Any

import jwt
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.requests import Request
from starlette.responses import Response

from config import (
    settings,
    REDIS_TIMEOUT_SECONDS,
)
from .security import decode_access_token


STORAGE_OPTIONS: dict[str,
                      Any] = {
                          "socket_timeout": REDIS_TIMEOUT_SECONDS,
                          "socket_connect_timeout": REDIS_TIMEOUT_SECONDS,
                      }


def get_identifier(request: Request) -> str:
    """
    Get rate limit identifier

    Uses the user ID from a verified access token, otherwise the client address
    """
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        with contextlib.suppress(jwt.InvalidTokenError):
            return f"user:{decode_access_token(token)['sub']}"

    return get_remote_address(request)


class AppLimiter(Limiter):
    """
    Limiter with a default limit for every route of the app

    SlowAPIMiddleware is made for this, but it looks at the routes of the app alone and
    lets every request to an included router through
    """
    def apply_default(self, request: Request, response: Response) -> None:
        """
        Dependency that counts a request, unless its route has a limit of its own
        """
        endpoint = request.scope["endpoint"]
        if f"{endpoint.__module__}.{endpoint.__name__}" in self._route_limits:
            return

        self._check_request_limit(request, endpoint)
        self._inject_headers(response, request.state.view_rate_limit)


limiter = AppLimiter(
    key_func = get_identifier,
    key_style = "endpoint",
    storage_uri = str(settings.REDIS_URL) if settings.REDIS_URL else None,
    storage_options = STORAGE_OPTIONS,
    default_limits = [settings.RATE_LIMIT_DEFAULT],
    headers_enabled = True,
    in_memory_fallback_enabled = True,
    swallow_errors = True,
)
