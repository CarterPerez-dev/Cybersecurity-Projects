"""
©AngelaMos | 2026
Base.py

The connection to PostgreSQL, and the base class of its tables

Every table gets created_at and updated_at from BaseDBModel, both in UTC. The
engine is created on import, but a connection is only opened when something
needs the database. A server that hangs is given up after a few seconds, whether
it leaves a new connection waiting or a query. Routes take a session from
get_session(). Sockets open one with async_session_maker for a single lookup.

Key exports:
  BaseDBModel - Base class of all tables
  open_pool - Makes a pool of connections to a server
  engine, async_session_maker - The pool of the app and sessions on it
  get_session - Dependency with one session per request
  is_database_healthy - Whether PostgreSQL answers, for /health

Connects to:
  User.py, Credential.py, IdentityKey.py, SignedPrekey.py, OneTimePrekey.py - the tables
  factory.py - asks for the health and closes the pool on shutdown
  outage.py - tells what the pool raises from a mistake
"""

from datetime import UTC, datetime
from collections.abc import AsyncGenerator

from sqlalchemy import DateTime, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    AsyncEngine,
    create_async_engine,
)
from sqlmodel import Field, SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import DATABASE_STEP_TIMEOUT_SECONDS, settings


class BaseDBModel(SQLModel):
    """
    Base model with common timestamp fields
    """
    created_at: datetime = Field(
        default_factory = lambda: datetime.now(UTC),
        nullable = False,
        sa_type = DateTime(timezone = True),
    )
    updated_at: datetime = Field(
        default_factory = lambda: datetime.now(UTC),
        nullable = False,
        sa_type = DateTime(timezone = True),
        sa_column_kwargs = {"onupdate": lambda: datetime.now(UTC)},
    )


def open_pool(url: str) -> AsyncEngine:
    """
    Make a pool that never waits long for a free connection or for the server
    """
    return create_async_engine(
        url,
        echo = settings.DEBUG,
        pool_size = settings.DB_POOL_SIZE,
        max_overflow = settings.DB_MAX_OVERFLOW,
        pool_pre_ping = True,
        pool_timeout = DATABASE_STEP_TIMEOUT_SECONDS,
        connect_args = {
            "timeout": DATABASE_STEP_TIMEOUT_SECONDS,
            "command_timeout": DATABASE_STEP_TIMEOUT_SECONDS,
        },
    )


engine = open_pool(str(settings.DATABASE_URL))

async_session_maker = async_sessionmaker(
    bind = engine,
    class_ = AsyncSession,
    expire_on_commit = False,
)


async def get_session() -> AsyncGenerator[AsyncSession]:
    """
    Dependency for getting database sessions
    """
    async with async_session_maker() as session:
        yield session


async def is_database_healthy() -> bool:
    """
    Whether PostgreSQL answers a query right now
    """
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError):
        return False
    return True
