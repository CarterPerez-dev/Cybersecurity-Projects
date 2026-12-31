"""
ⒸAngelaMos | 2025
database.py

Database engines, sessions and transactions

A session commits when its block ends and rolls back if anything was
raised. An error that only means that another request was faster becomes
a ConflictError. The app uses the async side alone: nothing asks for the
sync engine or its sessions, and Alembic creates an engine in env.py.

Key exports:
  sessionmanager - the one DatabaseSessionManager of a worker
  get_db_session - session of a request, see DBSession

Connects to:
  config.py, exceptions.py - DB_* settings, SQLSTATE codes, ConflictError
  factory.py, health_routes.py - open the engines, check the connection
  core/dependencies.py - wraps get_db_session as DBSession
"""

import contextlib
from collections.abc import (
    AsyncIterator,
    Iterator,
)

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    AsyncConnection,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.orm.exc import StaleDataError

from config import (
    settings,
    SQLSTATE_DEADLOCK_DETECTED,
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
)
from .exceptions import ConflictError


CONFLICT_STATES = {
    SQLSTATE_DEADLOCK_DETECTED,
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
}


def is_conflict(error: Exception) -> bool:
    """
    Check if another request got in the way, so that trying again can help

    It has taken a unique value, deleted a row that is needed, or both have waited for
    each other. SQLAlchemy raises StaleDataError if the row to update is the deleted one.
    Every other error is a bug in the app, which has to end in a 500 and in the log
    """
    if isinstance(error, StaleDataError):
        return True
    if not isinstance(error, DBAPIError):
        return False
    return getattr(error.orig, "sqlstate", None) in CONFLICT_STATES


class DatabaseSessionManager:
    """
    Manages database connections and sessions for both sync and async contexts
    """
    def __init__(self) -> None:
        self._async_engine: AsyncEngine | None = None
        self._sync_engine: Engine | None = None
        self._async_sessionmaker: async_sessionmaker[AsyncSession] | None = None
        self._sync_sessionmaker: sessionmaker[Session] | None = None

    def init(self, database_url: str) -> None:
        """
        Initialize database engines and session factories
        """
        base_url = make_url(database_url)

        async_url = base_url.set(drivername = "postgresql+asyncpg")
        self._async_engine = create_async_engine(
            async_url,
            pool_size = settings.DB_POOL_SIZE,
            max_overflow = settings.DB_MAX_OVERFLOW,
            pool_timeout = settings.DB_POOL_TIMEOUT,
            pool_recycle = settings.DB_POOL_RECYCLE,
            pool_pre_ping = True,
            echo = settings.DEBUG,
        )
        self._async_sessionmaker = async_sessionmaker(
            bind = self._async_engine,
            class_ = AsyncSession,
            autocommit = False,
            autoflush = False,
            expire_on_commit = False,
        )

        sync_url = base_url.set(drivername = "postgresql+psycopg2")
        self._sync_engine = create_engine(
            sync_url,
            pool_size = settings.DB_POOL_SIZE,
            max_overflow = settings.DB_MAX_OVERFLOW,
            pool_timeout = settings.DB_POOL_TIMEOUT,
            pool_recycle = settings.DB_POOL_RECYCLE,
            pool_pre_ping = True,
            echo = settings.DEBUG,
        )
        self._sync_sessionmaker = sessionmaker(
            bind = self._sync_engine,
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

        if self._sync_engine:
            self._sync_engine.dispose()
            self._sync_engine = None
            self._sync_sessionmaker = None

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

    @property
    def sync_engine(self) -> Engine:
        """
        Sync engine for the same database
        """
        if self._sync_engine is None:
            raise RuntimeError("DatabaseSessionManager is not initialized")
        return self._sync_engine

    @contextlib.contextmanager
    def sync_session(self) -> Iterator[Session]:
        """
        Sync session that commits on success and rolls back on an exception
        """
        if self._sync_sessionmaker is None:
            raise RuntimeError("DatabaseSessionManager is not initialized")

        session = self._sync_sessionmaker()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


sessionmanager = DatabaseSessionManager()


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """
    FastAPI dependency for database sessions

    Depend on DBSession instead. Its function scope makes the commit happen before the
    response is sent, and all dependencies of a request share the one session
    """
    async with sessionmanager.session() as session:
        yield session
