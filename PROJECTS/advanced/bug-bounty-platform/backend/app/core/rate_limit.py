"""
ⒸAngelaMos | 2025
rate_limit.py

Request limits, counted for each route and client

A client is the user of a verified access token, otherwise an address,
so a made-up token does not buy a new quota. With REDIS_URL set, all
workers count together. Without it, and while Redis is away, each worker
counts for itself.

A request asks Redis one question. A thread asks it, because nothing can
interrupt the lookup of a name, and the request does not wait for longer
than REDIS_TIMEOUT_SECONDS. After the first question without an answer
the worker counts alone, and a thread asks again every few seconds until
Redis counts as fast as a request needs it. The log says redis_lost with
the reason when that begins, and redis_back when it is over.

Key exports:
  limiter - applies the default limit, its limit() sets another for a route
  SharedStorage - the counters, in Redis and in the memory of a worker
  STORAGE_OPTIONS - timeouts for the connection to Redis

Connects to:
  security.py - calls decode_access_token
  logging.py - reports with get_logger and reason_of
  factory.py - runs apply_default, and add_headers for a 429
  health_routes.py - uses STORAGE_OPTIONS
  auth/routes.py, user/routes.py - limit login, sign-up and password changes
"""

import contextlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import jwt
import redis
from limits.storage import MemoryStorage
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.requests import Request
from starlette.responses import Response

from config import (
    settings,
    REDIS_RETRY_SECONDS,
    REDIS_TIMEOUT_SECONDS,
)
from .logging import get_logger, reason_of
from .security import decode_access_token


logger = get_logger(__name__)

STORAGE_OPTIONS: dict[str,
                      Any] = {
                          "socket_timeout": REDIS_TIMEOUT_SECONDS,
                          "socket_connect_timeout": REDIS_TIMEOUT_SECONDS,
                      }

SHARED = "shared+"
SHARED_SCHEMES = [f"{SHARED}redis", f"{SHARED}rediss"]

SEARCH = "redis_search"


class SharedStorage(MemoryStorage):
    """
    Counters in the memory of this worker, which follow those in Redis while it answers

    What a limit looks like is therefore known without another question, and nobody gets
    a new quota when Redis goes away
    """
    STORAGE_SCHEME = SHARED_SCHEMES

    def __init__(self, uri: str, **options: Any) -> None:
        super().__init__()
        self._redis = redis.from_url(uri.removeprefix(SHARED), **options)
        self._threads = ThreadPoolExecutor()
        self._lock = threading.Lock()
        self._is_away = False

    def incr(self, key: str, expiry: float, amount: int = 1) -> int:
        """
        Count in Redis for all workers, or for this one alone while Redis is away
        """
        if not self._is_away:
            question = self._threads.submit(self._count, key, expiry, amount)
            try:
                count, seconds = question.result(REDIS_TIMEOUT_SECONDS)
            except Exception as error:
                question.cancel()
                self._lose(error)
            else:
                with self._lock:
                    self.clear(key)
                    super().incr(key, seconds, count)
                return count

        return super().incr(key, expiry, amount)

    def _count(self, key: str, expiry: float, amount: int) -> tuple[int, float]:
        """
        Count in Redis, and return the count with the seconds that are left of its window
        """
        pipeline = self._redis.pipeline()
        pipeline.incrby(key, amount)
        pipeline.expire(key, int(expiry), nx = True)
        pipeline.pttl(key)
        count, _, milliseconds = pipeline.execute()
        return count, milliseconds / 1000

    def _lose(self, error: Exception) -> None:
        """
        Ask Redis nothing any more, and let one thread find out when it is back
        """
        with self._lock:
            if self._is_away:
                return
            self._is_away = True

        logger.warning("redis_lost", reason = reason_of(error))
        threading.Thread(target = self._search, name = SEARCH, daemon = True).start()

    def _search(self) -> None:
        """
        Ask every few seconds, and let the requests ask again once Redis is back
        """
        is_back = False
        while not is_back:
            time.sleep(REDIS_RETRY_SECONDS)
            is_back = self._counts_in_time()

        logger.info("redis_back")
        self._is_away = False

    def _counts_in_time(self) -> bool:
        """
        Check if Redis counts, and as fast as a request needs it
        """
        began = time.monotonic()
        with contextlib.suppress(Exception):
            self._count(SEARCH, REDIS_RETRY_SECONDS, 1)
            return time.monotonic() - began < REDIS_TIMEOUT_SECONDS
        return False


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
        self.add_headers(request, response)

    def add_headers(self, request: Request, response: Response) -> None:
        """
        Tell the client how many requests are left, and when it has all of them again
        """
        self._inject_headers(response, request.state.view_rate_limit)


limiter = AppLimiter(
    key_func = get_identifier,
    key_style = "endpoint",
    storage_uri = f"{SHARED}{settings.REDIS_URL}" if settings.REDIS_URL else None,
    storage_options = STORAGE_OPTIONS,
    default_limits = [settings.RATE_LIMIT_DEFAULT],
    headers_enabled = True,
)
