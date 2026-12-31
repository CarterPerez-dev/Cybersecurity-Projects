"""
©AngelaMos | 2026
database.py

Sessions on PostgreSQL that end in time, and a memory for the
fact that it is away

Somebody waits for almost everything that is asked here, so a
session has a deadline for all that is done in it. It is
shorter than the patience of the dashboard and of nginx. What
does not end in time is cancelled, on the server too, and
raises DatabaseTooSlowError

Getting a connection has a shorter deadline of its own. It
covers the wait for a free one, the lookup of the server's
name, and a question on the connection, which the engine asks
because of pool_pre_ping. A server that is gone or that hangs
is noticed there and raises DatabaseUnavailableError

A container that was stopped is gone from the name service
too, and the lookup takes eight seconds to say so. Therefore
one caller finds out, and nobody waits after that: until
PostgreSQL answers again, every session is refused at once,
and a task asks every DATABASE_RETRY_SECONDS

Connects to:
  factory.py             - creates the Database and closes it
  cli/main               - session for the record of a training
  api/deps               - session for a request
  api/errors             - turns both errors into an answer
  api/health             - answers() for the readiness probe
  api/models_api         - sessions for the status and a retrain,
                            and answers() before one starts
  core/alerts/dispatcher - session for an event, and keeps
                            events while PostgreSQL is away
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.log_config import Throttle


logger = logging.getLogger(__name__)

DATABASE_CONNECT_SECONDS = 3.0
DATABASE_REQUEST_SECONDS = 10.0
DATABASE_CHECK_SECONDS = 2.0
DATABASE_RETRY_SECONDS = 2.0

SessionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


class DatabaseOutageError(Exception):
    """
    PostgreSQL did not do what it was asked for, and may do it later
    """


class DatabaseUnavailableError(DatabaseOutageError):
    """
    PostgreSQL is gone, hangs, or takes no connection
    """
    def __init__(self) -> None:
        super().__init__("The database cannot be reached")


class DatabaseTooSlowError(DatabaseOutageError):
    """
    PostgreSQL works on it for longer than anybody can wait
    """
    def __init__(self) -> None:
        super().__init__("The database took too long to answer")


class Database:
    """
    Hands out sessions as long as PostgreSQL is there
    """
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._sessions = async_sessionmaker(
            engine,
            class_ = AsyncSession,
            expire_on_commit = False,
        )
        self._search: asyncio.Task[None] | None = None
        self._throttle = Throttle()

    @asynccontextmanager
    async def session(
        self,
        seconds: float | None = None,
    ) -> AsyncIterator[AsyncSession]:
        """
        A session with a connection that works, which ends after the given time
        or the one that a request has
        """
        if self._search not in (None, asyncio.current_task()):
            raise DatabaseUnavailableError
        is_connected = False
        try:
            async with (
                    asyncio.timeout(seconds or DATABASE_REQUEST_SECONDS),
                    self._sessions() as session,
            ):
                async with asyncio.timeout(DATABASE_CONNECT_SECONDS):
                    await session.connection()
                is_connected = True
                yield session
        except Exception as exc:
            if is_connected and isinstance(exc, TimeoutError):
                raise DatabaseTooSlowError from exc
            if is_connected and not _is_lost(exc):
                raise
            self._look_for_it(exc)
            raise DatabaseUnavailableError from exc

    async def answers(self) -> bool:
        """
        Whether PostgreSQL answers a question right now
        """
        with suppress(Exception):
            async with self.session(DATABASE_CHECK_SECONDS) as session:
                await session.execute(text("SELECT 1"))
                return True
        return False

    async def close(self) -> None:
        """
        Stop looking for PostgreSQL, and give all connections back
        """
        if self._search is not None:
            self._search.cancel()
            await asyncio.wait([self._search])
        with suppress(TimeoutError):
            async with asyncio.timeout(DATABASE_CHECK_SECONDS):
                await self._engine.dispose()

    def _look_for_it(self, reason: Exception) -> None:
        """
        Refuse every session from now on, until PostgreSQL answers again
        """
        if self._search is not None:
            return
        if self._throttle.allows("outage"):
            logger.error(
                "PostgreSQL cannot be used: %s",
                repr(reason) if str(reason) else "no answer in time",
            )
        self._search = asyncio.create_task(self._ask_until_it_answers())

    async def _ask_until_it_answers(self) -> None:
        """
        Ask PostgreSQL again and again, and allow sessions once it is back
        """
        while not await self.answers():
            await asyncio.sleep(DATABASE_RETRY_SECONDS)
        self._search = None
        if self._throttle.allows("return"):
            logger.info("PostgreSQL can be used again")


def _is_lost(exc: Exception) -> bool:
    """
    Whether this says that the connection or the server is gone, and not that
    something was wrong with the question
    """
    if isinstance(exc, DBAPIError) and exc.connection_invalidated:
        return True
    return isinstance(exc, OSError | OperationalError)
