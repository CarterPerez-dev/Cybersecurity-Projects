"""
ⒸAngelaMos | 2025
database.py

Database engine, sessions and transactions

A session commits when its block ends and rolls back if anything was
raised. An error that only means that another request was faster becomes
a ConflictError. A server that hangs keeps no request waiting for long:
opening a connection, getting a free one and every statement have a
deadline. Alembic creates an engine of its own in env.py, without them.

A request that cannot use the database ends in DatabaseUnavailable,
wherever that shows, and the log has one line with the reason for it.

Key exports:
  sessionmanager - the one DatabaseSessionManager of a worker
  get_db_session - session of a request, see DBSession
  is_outage, is_conflict - tell errors that are no mistake of the app

Connects to:
  config.py - DB_* settings, deadlines, codes of PostgreSQL
  exceptions.py - ConflictError and DatabaseUnavailable
  logging.py - get_logger, and reason_of for the log
  factory.py, health_routes.py - open the engine, check the connection
  core/dependencies.py - wraps get_db_session as DBSession
"""

import contextlib
from collections.abc import AsyncIterator

from sqlalchemy.engine.url import make_url
from sqlalchemy.exc import DBAPIError, TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    AsyncConnection,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm.exc import StaleDataError

from config import (
    settings,
    DATABASE_CONNECT_TIMEOUT_SECONDS,
    DATABASE_POOL_TIMEOUT_SECONDS,
    DATABASE_STATEMENT_TIMEOUT_SECONDS,
    SQLSTATES_WITHOUT_CONNECTION,
    SQLSTATE_DEADLOCK_DETECTED,
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
)
from .exceptions import ConflictError, DatabaseUnavailable
from .logging import get_logger, reason_of


logger = get_logger(__name__)

CONFLICT_STATES = {
    SQLSTATE_DEADLOCK_DETECTED,
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
}


def is_outage(error: Exception) -> bool:
    """
    Check if PostgreSQL is gone, hangs or takes no connection

    The driver raises what the system says while it connects, and a TimeoutError after a
    deadline. Both are an OSError, and nothing else in a route uses the network or files.
    Once there was a connection, SQLAlchemy knows if it is lost
    """
    if not isinstance(error, DBAPIError):
        return isinstance(error, OSError | PoolTimeoutError)
    if error.connection_invalidated:
        return True
    state = getattr(error.orig, "sqlstate", None) or ""
    return state.startswith(SQLSTATES_WITHOUT_CONNECTION)


@contextlib.asynccontextmanager
async def explain_outage() -> AsyncIterator[None]:
    """
    Turn a lost database into an error that a visitor can read, and log one line about it

    Raises:
        DatabaseUnavailable: If the block could not use the database
    """
    try:
        yield
    except Exception as error:
        if not is_outage(error):
            raise
        logger.error("database_unavailable", reason = reason_of(error))
        raise DatabaseUnavailable from error


def is_conflict(error: Exception) -> bool:
    """
    Check if another request got in the way, so that trying again can help

    It has taken a unique value, deleted a row that is needed, or both have waited for
    each other. SQLAlchemy raises StaleDataError if the row to update is the deleted one.
    What is neither this nor an outage is a bug in the app, which has to end in a 500
    """
    if isinstance(error, StaleDataError):
        return True
    if not isinstance(error, DBAPIError):
        return False
    return getattr(error.orig, "sqlstate", None) in CONFLICT_STATES


class DatabaseSessionManager:
    """
    Manages the database connections and sessions of a worker
    """
    def __init__(self) -> None:
        self._async_engine: AsyncEngine | None = None
        self._async_sessionmaker: async_sessionmaker[AsyncSession] | None = None

    def init(self, database_url: str) -> None:
        """
        Initialize the database engine and the session factory
        """
        self._async_engine = create_async_engine(
            make_url(database_url).set(drivername = "postgresql+asyncpg"),
            pool_size = settings.DB_POOL_SIZE,
            max_overflow = settings.DB_MAX_OVERFLOW,
            pool_timeout = DATABASE_POOL_TIMEOUT_SECONDS,
            pool_recycle = settings.DB_POOL_RECYCLE,
            pool_pre_ping = True,
            echo = settings.DEBUG,
            connect_args = {
                "timeout": DATABASE_CONNECT_TIMEOUT_SECONDS,
                "command_timeout": DATABASE_STATEMENT_TIMEOUT_SECONDS,
            },
        )
        self._async_sessionmaker = async_sessionmaker(
            bind = self._async_engine,
            class_ = AsyncSession,
            autocommit = False,
            autoflush = False,
            expire_on_commit = False,
        )

    async def close(self) -> None:
        """
        Dispose of all database connections
        """
        if self._async_engine:
            await self._async_engine.dispose()
            self._async_engine = None
            self._async_sessionmaker = None

    @contextlib.asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """
        Async context manager for database sessions

        Handles commit on success, rollback on exception

        Raises:
            ConflictError: If another request changed the same data first
        """
        if self._async_sessionmaker is None:
            raise RuntimeError("DatabaseSessionManager is not initialized")

        session = self._async_sessionmaker()
        try:
            yield session
            await session.commit()
        except Exception as error:
            await session.rollback()
            if is_conflict(error):
                raise ConflictError(
                    "Another request changed the same data first, try again"
                ) from error
            raise
        finally:
            await session.close()

    @contextlib.asynccontextmanager
    async def connect(self) -> AsyncIterator[AsyncConnection]:
        """
        Async context manager for raw database connections
        """
        if self._async_engine is None:
            raise RuntimeError("DatabaseSessionManager is not initialized")

        async with self._async_engine.begin() as connection:
            yield connection


sessionmanager = DatabaseSessionManager()


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """
    FastAPI dependency for database sessions

    Depend on DBSession instead. Its function scope makes the commit happen before the
    response is sent, and all dependencies of a request share the one session
    """
    async with explain_outage(), sessionmanager.session() as session:
        yield session
