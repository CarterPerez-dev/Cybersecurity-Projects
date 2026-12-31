"""
©AngelaMos | 2026
extensions.py

MongoDB and Redis connection management

Initializes and exposes the MongoEngine and Redis clients used
throughout the backend. init_mongo and init_redis are called by
the app factory during startup. get_redis is called anywhere that
needs direct Redis access, raising if the client was never initialized.

No call waits without end. A Redis that is gone refuses at once, but a
server that hangs says nothing, and every request would hang with it.
Gone or hanging, MongoDB costs a request up to MONGO_QUERY_SECONDS.

Key exports:
  init_mongo - connects MongoEngine to MongoDB
  init_redis - creates the module-level Redis client
  get_redis - returns the Redis client or raises RuntimeError
  redis_options - connection options shared with the rate limiter
  check_connections - reports whether each database answers

Connects to:
  config.py - reads DATABASE_TIMEOUT_SECONDS, MONGO_QUERY_SECONDS
  __init__.py - calls init_mongo, init_redis and check_connections
  core/rate_limiting.py - calls redis_options
  core/streaming.py - calls get_redis
"""

from typing import TYPE_CHECKING, Any

import pymongo
import redis
from flask import Flask
from mongoengine import connect, disconnect, get_db
from pymongo.errors import PyMongoError
from redis.backoff import NoBackoff
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from redis.retry import Retry

from app.config import settings

if TYPE_CHECKING:
    from redis import Redis


_redis_client: Redis[str] | None = None


def init_mongo(app: Flask) -> None:
    """
    Connect MongoEngine to the configured MongoDB instance

    MongoDB stores UTC. Reading it back timezone-aware is what puts the
    offset into API responses, which browsers need to show local time.
    A query over many events may take long, and the time it gets covers
    finding the server too, so a missing one is noticed only after
    MONGO_QUERY_SECONDS
    """
    connect(
        db = app.config["MONGO_DB"],
        host = app.config["MONGO_URI"],
        alias = "default",
        tz_aware = True,
        serverSelectionTimeoutMS = int(settings.DATABASE_TIMEOUT_SECONDS * 1000),
        timeoutMS = int(settings.MONGO_QUERY_SECONDS * 1000),
    )


def close_mongo() -> None:
    """
    Disconnect MongoEngine from MongoDB
    """
    disconnect(alias = "default")


def redis_options() -> dict[str, Any]:
    """
    How long to wait for Redis, and what to try again

    A restart leaves broken connections in the pool, so those are worth
    a second try. A server that did not answer in time is not
    """
    return {
        "socket_connect_timeout": settings.DATABASE_TIMEOUT_SECONDS,
        "socket_timeout": settings.DATABASE_TIMEOUT_SECONDS,
        "retry": Retry(NoBackoff(),
                       1,
                       (RedisConnectionError,
                        )),
    }


def init_redis(app: Flask) -> None:
    """
    Initialize the module level Redis client from app config
    """
    global _redis_client
    _redis_client = redis.from_url(
        app.config["REDIS_URL"],
        decode_responses = True,
        **redis_options(),
    )


def get_redis() -> Redis[str]:
    """
    Return the initialized Redis client or raise if not ready
    """
    if _redis_client is None:
        raise RuntimeError("Redis not initialized")
    return _redis_client


def check_connections() -> dict[str, bool]:
    """
    Ask both databases for a reply
    """
    try:
        with pymongo.timeout(settings.DATABASE_TIMEOUT_SECONDS):
            get_db().command("ping")
        mongo = True
    except PyMongoError:
        mongo = False
    try:
        cache = bool(get_redis().ping())
    except RedisError:
        cache = False
    return {"mongo": mongo, "redis": cache}
