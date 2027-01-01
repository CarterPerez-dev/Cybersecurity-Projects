"""
©AngelaMos | 2026
outage.py

Ends the wait for a database that is away, and tells an outage from a mistake

A database can be gone, and it can take a question and never answer. Somebody
waits for almost everything that is asked of the three, so all that belongs to one
request has to be done in time. What the drivers raise when a database is away
becomes a DatabaseUnavailableError, whose message names the database for the log.
Any other error is passed on as it is.

Where one thing waits for the other, all these waits would add up. The messages of
a socket are handled one after the other. So after a failure, there is a pause in
which nothing is asked. It is in front of the first question, whichever database
was away, and what has piled up is refused at once. It is also in front of the time
limit, because running into that is a failure as well.

Key exports:
  answered_in_time - Context manager around everything that one request asks
  give_up_in_time - The same as a dependency for the HTTP routes
  Pause - The moment in which nothing is asked, one object for each line that waits

Connects to:
  factory.py - puts give_up_in_time() in front of the routes that ask a database
  websocket.py (api), websocket_manager.py, websocket_service.py - use
    answered_in_time() for what a socket asks
  surreal_manager.py, websocket_service.py - a Pause for the queries to SurrealDB,
    and one for chat messages
  Base.py, redis_manager.py, surreal_manager.py - end a single step earlier
  exception_handlers.py - answers a DatabaseUnavailableError
"""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app.config import DATABASE_PAUSE_SECONDS, DATABASE_REQUEST_TIMEOUT_SECONDS
from app.core.exceptions import DatabaseUnavailableError


@asynccontextmanager
async def answered_in_time() -> AsyncGenerator[None]:
    """
    Raise a DatabaseUnavailableError if a database is away or too slow
    """
    try:
        async with asyncio.timeout(DATABASE_REQUEST_TIMEOUT_SECONDS) as limit:
            yield
    except TimeoutError as exc:
        reason = "No answer in time" if limit.expired() else f"PostgreSQL: {exc!r}"
        raise DatabaseUnavailableError(reason) from exc
    except (RedisConnectionError, RedisTimeoutError) as exc:
        raise DatabaseUnavailableError(f"Redis: {exc}") from exc
    except (OSError, OperationalError, PoolTimeoutError) as exc:
        raise DatabaseUnavailableError(f"PostgreSQL: {exc!r}") from exc
    except DBAPIError as exc:
        if not exc.connection_invalidated:
            raise
        raise DatabaseUnavailableError(f"PostgreSQL: {exc!r}") from exc


async def give_up_in_time() -> AsyncGenerator[None]:
    """
    Dependency that ends a request in time if a database does not answer
    """
    async with answered_in_time():
        yield


class Pause:
    """
    Keeps anything from being asked for a moment after a database was away
    """
    def __init__(self) -> None:
        """
        Start without a pause
        """
        self._over_at = 0.0
        self._reason = ""

    @asynccontextmanager
    async def respected(self) -> AsyncGenerator[None]:
        """
        Raise a DatabaseUnavailableError at once for as long as the pause lasts
        """
        now = asyncio.get_running_loop().time
        if now() < self._over_at:
            raise DatabaseUnavailableError(f"{self._reason}, a moment ago")
        try:
            yield
        except DatabaseUnavailableError as exc:
            self._over_at = now() + DATABASE_PAUSE_SECONDS
            self._reason = exc.message
            raise
