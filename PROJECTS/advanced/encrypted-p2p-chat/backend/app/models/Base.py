"""
©AngelaMos | 2026
Base.py
"""

from datetime import UTC, datetime
from collections.abc import AsyncGenerator

from sqlalchemy import DateTime, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlmodel import Field, SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import settings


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


engine = create_async_engine(
    str(settings.DATABASE_URL),
    echo = settings.DEBUG,
    pool_size = settings.DB_POOL_SIZE,
    max_overflow = settings.DB_MAX_OVERFLOW,
    pool_pre_ping = True,
)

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
