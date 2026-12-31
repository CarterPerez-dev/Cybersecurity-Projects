"""
©AngelaMos | 2026
extensions.py

MongoDB and Redis connection management

Initializes and exposes the MongoEngine and Redis clients used
throughout the backend. init_mongo and init_redis are called by
the app factory during startup. get_redis is called anywhere that
needs direct Redis access, raising if the client was never initialized.

No call waits without end. Every operation on either database gets
DATABASE_TIMEOUT_SECONDS, and finding the server is part of it. Where
MongoDB may take longer, the caller says so with pymongo.timeout. PyMongo
takes the limit twice, because timeoutMS replaces the one for finding a
server, but only inside an operation. A request talks to Redis several
times, and all of that together has the one limit. The engine and the live
streams, which wait for new messages, have it for every answer.

A container that was stopped is gone from the name service too, and nothing
can interrupt a lookup that takes its time to say so. That is why a thread
connects to Redis, and why nobody waits for it longer than the limit. The
first command without an answer in time tells redis_watch. From then on every
other one in this process is refused at once, until a thread in the background
has got answers from Redis within the same limit. No command is tried twice,
because a restart of Redis only breaks connections that nobody uses, and the
pool replaces those.

Key exports:
  init_mongo - connects MongoEngine to MongoDB
  init_redis - creates the module-level Redis client
  get_redis - returns the Redis client or raises RuntimeError
  redis_options - how every Redis client connects, also the rate limiter's
  redis_watch - knows whether Redis was there a moment ago
  check_connections - reports whether each database answers

Connects to:
  config.py - reads REDIS_URL, DATABASE_TIMEOUT_SECONDS, REDIS_RETRY_SECONDS
  __init__.py - calls init_mongo, init_redis and check_connections
  core/rate_limiting.py - calls redis_options
  core/streaming.py - calls get_redis
"""

import socket
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

import redis
import structlog
from flask import Flask, g, has_request_context
from mongoengine import connect, get_db
from pymongo.errors import PyMongoError
from redis.connection import Connection, SSLConnection
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.config import settings

if TYPE_CHECKING:
    from redis import Redis


logger = structlog.get_logger()

SHORTEST_WAIT = 0.001
QUESTIONS_OF_A_REQUEST = 6

_redis_client: Redis[str] | None = None


def init_mongo(app: Flask) -> None:
    """
    Connect MongoEngine to the configured MongoDB instance

    MongoDB stores UTC. Reading it back timezone-aware is what puts the
    offset into API responses, which browsers need to show local time
    """
    limit = int(settings.DATABASE_TIMEOUT_SECONDS * 1000)
    connect(
        host = app.config["MONGO_URI"],
        alias = "default",
        tz_aware = True,
        serverSelectionTimeoutMS = limit,
        timeoutMS = limit,
    )


class RedisWatch:
    """
    Knows whether Redis was there a moment ago, and looks for it if not
    """
    def __init__(self) -> None:
        self.is_away = False
        self._lock = threading.Lock()

    def report(self, error: RedisError) -> None:
        """
        Take note that Redis did not answer, and start to look for it
        """
        with self._lock:
            if self.is_away:
                return
            logger.warning("redis_lost", error = str(error))
            questions = QUESTIONS_OF_A_REQUEST if has_request_context() else 1
            threading.Thread(
                target = self._look,
                args = [questions],
                daemon = True,
            ).start()
            self.is_away = True

    def _look(self, questions: int) -> None:
        """
        Look again every few seconds until the answers come in time
        """
        while not self._answers(questions):
            time.sleep(settings.REDIS_RETRY_SECONDS)
        with self._lock:
            self.is_away = False
            logger.info("redis_back")

    def _answers(self, questions: int) -> bool:
        """
        Check if Redis answers so many questions within the time limit
        """
        deadline = time.monotonic() + settings.DATABASE_TIMEOUT_SECONDS
        try:
            with redis.from_url(settings.REDIS_URL, **_time_limits()) as client:
                for _ in range(questions):
                    client.ping()
                    if time.monotonic() > deadline:
                        return False
        except Exception:
            return False
        return True


redis_watch = RedisWatch()


@contextmanager
def _on_the_clock() -> Iterator[float]:
    """
    Give the seconds that are left to wait for Redis, and count those it takes
    """
    waited = g.get("waited_for_redis", 0.0) if has_request_context() else 0.0
    began = time.monotonic()
    try:
        yield max(settings.DATABASE_TIMEOUT_SECONDS - waited, SHORTEST_WAIT)
    finally:
        if has_request_context():
            g.waited_for_redis = waited + time.monotonic() - began


class WatchedConnection(Connection):
    """
    A connection that nobody waits for while Redis is known to be away
    """
    def connect(self) -> None:
        """
        Connect, or refuse at once if there is nothing to connect to
        """
        if redis_watch.is_away:
            raise RedisConnectionError("Redis is away")
        try:
            super().connect()
        except (RedisConnectionError, RedisTimeoutError) as exc:
            redis_watch.report(exc)
            raise

    def read_response(self, *args: Any, **options: Any) -> Any:
        """
        Read an answer in the time that is left, and report a server that owes one
        """
        with _on_the_clock() as seconds:
            self._sock.settimeout(seconds)  # type: ignore[attr-defined]
            try:
                return super().read_response(*args, **options)
            except RedisTimeoutError as exc:
                redis_watch.report(exc)
                raise

    def _connect(self) -> socket.socket:
        """
        Let a thread find the server, and leave it behind when the time is up
        """
        attempt: Future[socket.socket] = Future()
        threading.Thread(target = self._try, args = [attempt], daemon = True).start()
        with _on_the_clock() as seconds:
            try:
                return attempt.result(seconds)
            except TimeoutError:
                attempt.add_done_callback(_hang_up)
                raise

    def _try(self, attempt: Future[socket.socket]) -> None:
        """
        Connect and hand over the result, or what went wrong
        """
        try:
            attempt.set_result(super()._connect())  # type: ignore[misc]
        except Exception as exc:
            attempt.set_exception(exc)


class WatchedSSLConnection(WatchedConnection, SSLConnection):
    """
    The same for an address that begins with rediss
    """


def _hang_up(attempt: Future[socket.socket]) -> None:
    """
    Close a connection that was made after everybody had stopped waiting
    """
    if attempt.exception() is None:
        attempt.result().close()


def _time_limits() -> dict[str, Any]:
    """
    How long to wait until Redis accepts a connection, and until it answers
    """
    return {
        "socket_connect_timeout": settings.DATABASE_TIMEOUT_SECONDS,
        "socket_timeout": settings.DATABASE_TIMEOUT_SECONDS,
    }


def redis_options() -> dict[str, Any]:
    """
    How every client in this process connects to Redis
    """
    is_encrypted = settings.REDIS_URL.startswith("rediss:")
    return {
        "connection_class": WatchedSSLConnection if is_encrypted else WatchedConnection,
        **_time_limits(),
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
        get_db().command("ping")
        mongo = True
    except PyMongoError:
        mongo = False
    try:
        cache = bool(get_redis().ping())
    except RedisError:
        cache = False
    return {"mongo": mongo, "redis": cache}
