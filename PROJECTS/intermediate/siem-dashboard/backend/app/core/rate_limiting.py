"""
©AngelaMos | 2026
rate_limiting.py

Flask-Limiter setup with Redis storage

Creates the module-level limiter instance keyed by remote address
and backed by Redis. init_limiter attaches it to the Flask app and
registers a JSON 429 handler. The limiter is imported directly by
route files that apply per-endpoint limits.

When Redis does not count, each web worker counts in its own memory, so a
password still cannot be guessed without end. It makes no difference whether
Redis is away, still loading, or out of memory. SteadyStorage decides that
anew for each count, so even the requests that are under way when it begins
are counted, however many there are. What a limit looks like is read from
where the last count went, because a full Redis refuses to count and still
answers questions. The log says limits_per_process with the reason when that
begins, and limits_shared when Redis counts again.

Key exports:
  limiter - Flask-Limiter instance applied as a decorator in routes
  init_limiter - attaches limiter to the app and registers 429 handler

Connects to:
  config.py - reads REDIS_URL, RATELIMIT_* settings
  core/logs.py - reports with Outage when the limits are not shared
  extensions.py - calls redis_options
  __init__.py - calls init_limiter
  routes/auth.py - imports limiter for stricter auth rate limits
  routes/logs.py - imports limiter for the ingest limit
"""

import contextlib
import time
from collections.abc import Callable
from typing import Any

import structlog
from flask import Flask, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from limits.storage import MemoryStorage, RedisStorage
from redis.exceptions import RedisError

from app.config import settings
from app.core.logs import Outage
from app.extensions import redis_options


logger = structlog.get_logger()

STEADY = "steady"


def _counting(method: str) -> Callable[..., Any]:
    """
    Return a method that counts in Redis, or in memory if Redis refuses
    """
    def count(storage: SteadyStorage, *args: Any, **options: Any) -> Any:
        try:
            counted = getattr(RedisStorage, method)(storage, *args, **options)
        except RedisError as exc:
            storage.outage.failed(exc)
            return getattr(storage.own_memory, method)(*args, **options)
        storage.outage.worked()
        return counted

    return count


def _reading(method: str) -> Callable[..., Any]:
    """
    Return a method that reads the counters where the last count went
    """
    def read(storage: SteadyStorage, *args: Any, **options: Any) -> Any:
        if not storage.outage.is_on:
            with contextlib.suppress(RedisError):
                return getattr(RedisStorage, method)(storage, *args, **options)
        return getattr(storage.own_memory, method)(*args, **options)

    return read


class SteadyStorage(RedisStorage):
    """
    Counters in Redis, and in the memory of this process while Redis fails
    """
    STORAGE_SCHEME = [STEADY]  # noqa: RUF012

    def __init__(self, _uri: str, **options: Any) -> None:
        super().__init__(settings.REDIS_URL, **options)
        self.own_memory = MemoryStorage()
        self.outage = Outage("limits_per_process", "limits_shared")

    incr = _counting("incr")
    acquire_entry = _counting("acquire_entry")
    acquire_sliding_window_entry = _counting("acquire_sliding_window_entry")
    get = _reading("get")
    get_expiry = _reading("get_expiry")
    get_moving_window = _reading("get_moving_window")
    get_sliding_window = _reading("get_sliding_window")


limiter = Limiter(
    key_func = get_remote_address,
    storage_uri = f"{STEADY}://",
    storage_options = redis_options(),
    strategy = settings.RATELIMIT_STRATEGY,
    default_limits = [settings.RATELIMIT_DEFAULT],
    headers_enabled = settings.RATELIMIT_HEADERS_ENABLED,
)


def init_limiter(app: Flask) -> None:
    """
    Attach the limiter and answer 429 in the shape of every other error

    The Retry-After header is added by the extension after this handler
    """
    limiter.init_app(app)

    @app.errorhandler(429)
    def handle_rate_limit(e: Any) -> tuple[Any, int]:
        logger.warning("rate_limit_exceeded", description = str(e.description))
        breached = limiter.current_limit
        return jsonify(
            {
                "error": "RateLimitExceeded",
                "message": "Too many requests",
                "retry_after": max(breached.reset_at - int(time.time()),
                                   0) if breached else None,
            }
        ), 429
