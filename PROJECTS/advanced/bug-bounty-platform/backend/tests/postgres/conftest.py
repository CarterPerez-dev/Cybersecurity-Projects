"""
©AngelaMos | 2026
conftest.py

Fixtures for behavior that only a real PostgreSQL server shows
"""

import asyncio
import os
from pathlib import Path
from uuid import uuid4
from collections.abc import AsyncIterator

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from config import settings
from core.database import sessionmanager
from core.rate_limit import limiter
from factory import create_app


BACKEND_ROOT = Path(__file__).resolve().parents[2]

SERVER_URL = os.environ.get("TEST_DATABASE_URL")

POLL_SECONDS = 0.01

LOCK_WAITS = text(
    """
    SELECT count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND wait_event_type = 'Lock'
    """
)


async def finish_or_block(task: asyncio.Task, connection: AsyncConnection) -> None:
    """
    Let a task run until it is done or waits for another transaction
    """
    while not task.done() and not await connection.scalar(LOCK_WAITS):
        await asyncio.wait([task], timeout = POLL_SECONDS)


class Migrations:
    """
    Alembic commands, run in a thread because env.py starts its own event loop
    """
    def __init__(self) -> None:
        self.config = Config()
        self.config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))

    async def upgrade(self, revision: str = "head") -> None:
        await asyncio.to_thread(command.upgrade, self.config, revision)

    async def downgrade(self, revision: str) -> None:
        await asyncio.to_thread(command.downgrade, self.config, revision)

    async def check(self) -> None:
        await asyncio.to_thread(command.check, self.config)


@pytest.fixture
async def database_url(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[str]:
    """
    Empty database that exists for one test
    """
    if not SERVER_URL:
        pytest.skip("TEST_DATABASE_URL does not name a PostgreSQL server")

    server = make_url(SERVER_URL)
    name = f"test_{uuid4().hex}"
    url = server.set(database = name).render_as_string(hide_password = False)
    monkeypatch.setattr(settings, "DATABASE_URL", url)

    engine = create_async_engine(
        server,
        isolation_level = "AUTOCOMMIT",
        poolclass = NullPool,
    )
    async with engine.connect() as conn:
        await conn.execute(text(f"CREATE DATABASE {name}"))

    yield url

    async with engine.connect() as conn:
        await conn.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))


@pytest.fixture
def migrations(database_url: str) -> Migrations:
    """
    Migration commands for the test database
    """
    return Migrations()


@pytest.fixture
async def app_database(
    database_url: str,
    migrations: Migrations,
) -> AsyncIterator[None]:
    """
    Migrated database that the app is connected to
    """
    await migrations.upgrade()
    sessionmanager.init(database_url)
    yield
    await sessionmanager.close()


@pytest.fixture
def app(app_database: None) -> FastAPI:
    """
    Application on PostgreSQL, which the shared client fixture talks to
    """
    limiter.reset()
    return create_app()


@pytest.fixture
async def connection(database_url: str) -> AsyncIterator[AsyncConnection]:
    """
    Autocommit connection for arranging and checking the test database
    """
    engine = create_async_engine(
        database_url,
        isolation_level = "AUTOCOMMIT",
        poolclass = NullPool,
    )
    async with engine.connect() as conn:
        yield conn
