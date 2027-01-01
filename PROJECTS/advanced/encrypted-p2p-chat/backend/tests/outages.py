"""
©AngelaMos | 2026
outages.py

Takes a database away from the app, so tests can see what it says then

The app keeps its real drivers and looks for the database at another port. That
one accepts connections and never answers, like a server that hangs, or it is
closed. Whoever asks gives up after a moment, so that a test does not have to
wait as long as a visitor. A pause that begins meanwhile is over when the
database is back.

Key exports:
  DATABASES, WAYS_TO_BE_AWAY - What database_away() can take away, and how
  database_away - Context manager during which one database cannot be reached
  no_answer - Takes the place of a function that would ask a database
  SESSION_USERS - The modules that open database sessions
  forget_pauses - Has everything asked again that was away a moment ago

Connects to:
  Base.py, redis_manager.py, surreal_manager.py - lose their database
  outage.py - the Pause in surreal_manager.py and websocket_service.py
  conftest.py - gives the SESSION_USERS a file instead of PostgreSQL
  test_outages.py, test_websocket.py, test_surreal_manager.py - use it
"""

import asyncio
import contextlib
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlmodel.ext.asyncio.session import AsyncSession

from app.api import websocket as websocket_api
from app.config import settings
from app.core import redis_manager as redis_module
from app.core import surreal_manager as surreal_module
from app.core import websocket_manager
from app.core.redis_manager import redis_manager
from app.core.surreal_manager import surreal_db
from app.models import Base
from app.services import websocket_service


DATABASES = ("postgres", "redis", "surrealdb")
WAYS_TO_BE_AWAY = ("hangs", "is gone")
SESSION_USERS = (Base, websocket_api, websocket_manager, websocket_service)
PAUSES = (
    surreal_db._pause,
    websocket_service.websocket_service._chat_pause,
)

A_MOMENT = 0.1
LONGER_THAN_ANY_ATTEMPT = 20
LONGER_THAN_ANY_TEST = 60.0
CLOSED_PORT = 1


async def _never_answer(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """
    Take what a client sends until it hangs up
    """
    with contextlib.suppress(ConnectionError):
        await reader.read()
    writer.close()


@asynccontextmanager
async def _dead_port(way: str) -> AsyncGenerator[int]:
    """
    A port that hangs, or one where nobody listens
    """
    if way == "is gone":
        yield CLOSED_PORT
        return
    server = await asyncio.start_server(_never_answer, "127.0.0.1", 0)
    yield server.sockets[0].getsockname()[1]
    server.close()
    server.abort_clients()


def forget_pauses(patch: pytest.MonkeyPatch) -> None:
    """
    End every pause, and those that begin from now on when the patch is undone
    """
    for pause in PAUSES:
        patch.setattr(pause, "_over_at", 0.0)


@asynccontextmanager
async def database_away(name: str, way: str) -> AsyncGenerator[None]:
    """
    Have the app look for one database where it cannot be reached
    """
    async with _dead_port(way) as port:
        with pytest.MonkeyPatch.context() as patch:
            forget_pauses(patch)
            look_elsewhere = {
                "postgres": _postgres_at,
                "redis": _redis_at,
                "surrealdb": _surreal_at,
            }
            async with look_elsewhere[name](f"127.0.0.1:{port}", patch):
                yield


@asynccontextmanager
async def _postgres_at(address: str, patch: pytest.MonkeyPatch) -> AsyncGenerator[None]:
    """
    Take every database session from a pool of connections to this address
    """
    patch.setattr(Base, "DATABASE_STEP_TIMEOUT_SECONDS", A_MOMENT)
    pool = Base.open_pool(f"postgresql+asyncpg://chat:unused@{address}/chat")
    patch.setattr(Base, "engine", pool)
    for module in SESSION_USERS:
        maker = async_sessionmaker(pool, class_ = AsyncSession)
        patch.setattr(module, "async_session_maker", maker)
    yield
    await pool.dispose()


@asynccontextmanager
async def _redis_at(address: str, patch: pytest.MonkeyPatch) -> AsyncGenerator[None]:
    """
    Give the Redis manager a client that connects to this address
    """
    patch.setattr(redis_module, "DATABASE_STEP_TIMEOUT_SECONDS", A_MOMENT)
    patch.setattr(settings, "REDIS_URL", f"redis://{address}")
    patch.setattr(redis_manager, "pool", None)
    patch.setattr(redis_manager, "client", None)
    async with asyncio.timeout(LONGER_THAN_ANY_ATTEMPT):
        with pytest.raises(RedisError):
            await redis_manager.connect()
    yield
    await redis_manager.disconnect()


@asynccontextmanager
async def _surreal_at(address: str, patch: pytest.MonkeyPatch) -> AsyncGenerator[None]:
    """
    Lose the connection to SurrealDB and look for a new one at this address
    """
    patch.setattr(surreal_module, "DATABASE_STEP_TIMEOUT_SECONDS", A_MOMENT)
    patch.setattr(settings, "SURREAL_URL", f"ws://{address}")
    patch.setattr(surreal_db, "db", None)
    patch.setattr(surreal_db, "_connecting", None)
    yield
    await surreal_db.disconnect()


async def no_answer(*_args: Any, **_kwargs: Any) -> Any:
    """
    Wait for something that never happens
    """
    await asyncio.Event().wait()
