"""
©AngelaMos | 2026
env.py

Runs the migrations on the database that the app uses

Alembic loads this file whenever it upgrades, downgrades or compares a
database. The address comes from the settings of the app, since alembic.ini has
none. Importing app.models registers every table, which is what a comparison
with the database needs. Offline mode prints the SQL and connects to nothing.

Connects to:
  config.py - DATABASE_URL
  models/__init__.py - imports every model
  alembic.ini - points to this folder and sets up the logging
  fastapi.dockerfile - runs alembic upgrade head before the server starts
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
    """
    Run the migrations on an open connection
    """
    context.configure(connection = connection, target_metadata = target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def _migrate_online() -> None:
    """
    Connect to the database, run the migrations and commit them
    """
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
