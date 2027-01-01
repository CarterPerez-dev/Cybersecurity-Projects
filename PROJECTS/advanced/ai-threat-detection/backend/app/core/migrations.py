"""
©AngelaMos | 2026
migrations.py

Brings the database schema up to date

upgrade_database applies every revision in alembic/versions
that the database does not have yet. The backend calls it at
each start, so a new revision takes effect by deploying it,
and vigil train calls it before it writes metadata, because
the container trains before the backend has started once. The
models never create tables themselves: a table that exists
without a recorded revision could not be changed later

The revisions run on a connection of the caller's engine.
alembic_config hands it to alembic/env.py, which opens its own
connection only when alembic is used from the command line. On
PostgreSQL all of them share one transaction, so a revision
that fails leaves the database as it was

Connects to:
  factory.py     - called in lifespan
  cli/main       - called before metadata is written
  alembic/env.py - runs the revisions
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import AsyncEngine


ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"


def alembic_config(connection: Connection) -> Config:
    """
    Settings with which alembic commands run on the given connection
    """
    config = Config(ALEMBIC_INI)
    config.attributes["connection"] = connection
    return config


async def upgrade_database(engine: AsyncEngine) -> None:
    """
    Apply the revisions the database does not have yet
    """
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: command.upgrade(alembic_config(sync), "head")
        )
