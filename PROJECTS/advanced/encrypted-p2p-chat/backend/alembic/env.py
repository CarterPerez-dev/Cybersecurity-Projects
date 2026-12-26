"""
©AngelaMos | 2026
env.py
"""

import asyncio
from logging.config import fileConfig

from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool
from sqlmodel import SQLModel

from alembic import context
import app.models  # noqa: F401
from app.config import settings


config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers = False)

target_metadata = SQLModel.metadata


def _migrate(connection: Connection) -> None:
    context.configure(connection = connection, target_metadata = target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def _migrate_online() -> None:
    engine = create_async_engine(str(settings.DATABASE_URL), poolclass = NullPool)
    async with engine.connect() as connection:
        await connection.run_sync(_migrate)
        await connection.commit()
    await engine.dispose()


def run_migrations_offline() -> None:
    """
    Write the migrations as SQL without connecting to a database
    """
    context.configure(
        url = str(settings.DATABASE_URL),
        target_metadata = target_metadata,
        literal_binds = True,
        dialect_opts = {"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(_migrate_online())
