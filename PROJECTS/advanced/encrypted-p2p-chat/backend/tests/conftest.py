"""
©AngelaMos | 2026
conftest.py

Fixtures that run the whole app without any server

PostgreSQL is replaced by SQLite in memory, SurrealDB by the engine built into
its SDK, and Redis by a class with a dictionary. SURREAL_URL can point the tests
at a real SurrealDB instead. Users register through the API with a software
passkey, which the WebAuthn library checks like any other.

Key exports:
  browser, register - A client with its own cookies, and a signed-up user in it
  sessions, db_session, test_user - Database sessions, and a user without a passkey
  surreal, redis - The other two stores, empty for each test
  KEYS - Made-up public keys that the API accepts

Connects to:
  factory.py - create_app() builds the app
  authenticator.py - the software passkey
"""

import secrets
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlmodel import SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from surrealdb.connections.async_embedded import AsyncEmbeddedSurrealConnection

from app.api import websocket as websocket_api
from app.config import settings
from app.core import websocket_manager
from app.core.rate_limit import limiter
from app.core.redis_manager import redis_manager
from app.core.surreal_manager import surreal_db
from app.factory import create_app
from app.models.Base import get_session
from app.models.User import User
from app.services import websocket_service
from tests.authenticator import SoftAuthenticator


KEYS = {
    "identity_key": "ik",
    "identity_key_ed25519": "ik-ed",
    "signed_prekey": "spk",
    "signed_prekey_signature": "sig",
    "one_time_prekeys": ["opk1",
                         "opk2"],
}


class MemoryRedis:
    """
    The few Redis commands the application issues, without expiry
    """
    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}

    async def ping(self) -> bool:
        return True

    async def setex(self, key: str, ttl: int, value: str) -> None:
        self.values[key] = value.encode()

    async def set(self, key: str, value: bytes, ex: int, nx: bool) -> None:
        self.values.setdefault(key, value)

    async def get(self, key: str) -> bytes | None:
        return self.values.get(key)

    async def getdel(self, key: str) -> bytes | None:
        return self.values.pop(key, None)

    async def delete(self, key: str) -> int:
        return int(self.values.pop(key, None) is not None)


@pytest_asyncio.fixture
async def sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncGenerator[async_sessionmaker[AsyncSession]]:
    """
    Sessions on one in-memory database, used by routes and sockets alike
    """
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass = StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    maker = async_sessionmaker(
        bind = engine,
        class_ = AsyncSession,
        expire_on_commit = False,
    )
    for module in (websocket_api, websocket_manager, websocket_service):
        monkeypatch.setattr(module, "async_session_maker", maker)
    yield maker
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(
    sessions: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession]:
    """
    One database session for tests that call services directly
    """
    async with sessions() as session:
        yield session


@pytest_asyncio.fixture
async def surreal(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[None]:
    """
    An empty SurrealDB database

    By default this is the engine embedded in the SDK, which starts with
    no accounts to sign in to. Set SURREAL_URL and SURREAL_PASSWORD to
    run the same tests against a server
    """
    async def skip_sign_in(self: object, credentials: dict[str, str]) -> None:
        return None

    monkeypatch.setattr(AsyncEmbeddedSurrealConnection, "signin", skip_sign_in)
    monkeypatch.setattr(settings, "SURREAL_DATABASE", f"test_{secrets.token_hex(8)}")
    await surreal_db.connect()
    yield
    await surreal_db.disconnect()


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch) -> MemoryRedis:
    """
    In-memory stand-in for the Redis client
    """
    memory = MemoryRedis()
    monkeypatch.setattr(redis_manager, "client", memory)
    return memory


@pytest.fixture
def app(
    sessions: async_sessionmaker[AsyncSession],
    surreal: None,
    redis: MemoryRedis,
) -> Iterator[FastAPI]:
    """
    The whole application on in-memory stores
    """
    async def session_override() -> AsyncGenerator[AsyncSession]:
        async with sessions() as session:
            yield session

    application = create_app()
    application.dependency_overrides[get_session] = session_override
    limiter.reset()
    yield application


@pytest.fixture
def browser(app: FastAPI) -> Callable[[], Any]:
    """
    Open an HTTP client with its own cookie jar
    """
    @asynccontextmanager
    async def _open() -> AsyncGenerator[AsyncClient]:
        async with AsyncClient(
                transport = ASGITransport(app = app),
                base_url = settings.RP_ORIGIN,
        ) as client:
            yield client

    return _open


@pytest.fixture
def register() -> Callable[..., Awaitable[dict[str, Any]]]:
    """
    Register a user through the API with a software passkey
    """
    async def _register(
        client: AsyncClient,
        username: str,
        passkey: SoftAuthenticator | None = None,
    ) -> dict[str,
              Any]:
        begun = await client.post(
            "/auth/register/begin",
            json = {
                "username": username,
                "display_name": username.title()
            },
        )
        assert begun.status_code == 200, begun.text
        passkey = passkey or SoftAuthenticator(settings.RP_ORIGIN)
        done = await client.post(
            "/auth/register/complete",
            json = {
                "username": username,
                "credential": passkey.register(begun.json())
            },
        )
        assert done.status_code == 201, done.text
        limiter.reset()
        return done.json()

    return _register


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession) -> User:
    """
    Create test user
    """
    user = User(
        username = "testuser",
        display_name = "Test User",
        is_active = True,
        is_verified = True,
        webauthn_user_handle = secrets.token_bytes(64),
    )
    db_session.add(user)
    await db_session.commit()
    return user
