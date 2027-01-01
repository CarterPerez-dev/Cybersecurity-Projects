"""
©AngelaMos | 2025
conftest.py

Test configuration, fixtures, and factories

The app runs on SQLite in memory, and every test is rolled back. All
sessions of a test share one connection, so a request sees rows that were
only flushed. Users with the same password share one hash, because Argon2
is slow on purpose. DATABASE_URL and SECRET_KEY are set above the imports,
because config.py reads them when it is imported. REDIS_URL is blank, so
that nothing is counted in the Redis of a stack that runs next to the tests.

Key exports:
  UserFactory, ProgramFactory, ReportFactory, RefreshTokenFactory - test data
  client, proxied_client - the app over HTTP, the second as if through nginx
  strict_client - gets the 500 of an unhandled error, not the error itself
  db_session, bearer - a database session, and headers that sign a user in
  ROOT_PATH - what nginx takes off a path, and uvicorn is told by a flag

Connects to:
  factory.py, database.py, rate_limit.py - set up anew for each test
  compose.yml - proxied_client takes FORWARDED_ALLOW_IPS from it
  postgres/conftest.py - replaces app with one on PostgreSQL
"""

import os
import sys
import secrets
from pathlib import Path


sys.path.insert(0, str(Path(__file__).parent / "app"))

os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test")
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ["REDIS_URL"] = ""

import hashlib
from datetime import (
    UTC,
    datetime,
    timedelta,
)
from typing import Any, ClassVar
from uuid import uuid4
from collections.abc import AsyncIterator

import yaml
import pytest
from fastapi import FastAPI
from httpx import (
    AsyncClient,
    ASGITransport,
)
import pytest_asyncio
from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from core.security import (
    hash_password,
    create_access_token,
)
from config import (
    ProgramStatus,
    ProgramVisibility,
    UserRole,
)
from core.database import sessionmanager
from core.rate_limit import limiter

from core.Base import Base
from factory import create_app
from user.User import User
from auth.RefreshToken import RefreshToken
from program.Program import Program
from report.Report import Report


PROJECT_ROOT = Path(__file__).resolve().parents[1]

ROOT_PATH = "/api"


@pytest_asyncio.fixture(scope = "session", loop_scope = "session")
async def test_engine():
    """
    Session scoped async engine with in memory SQLite
    StaticPool keeps single connection so DB persists
    """
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass = StaticPool,
        connect_args = {
            "check_same_thread": False,
            "autocommit": False,
        },
        echo = False,
    )

    @event.listens_for(engine.sync_engine, "connect")
    def enforce_foreign_keys(connection: Any, _: Any) -> None:
        """
        Make deletes cascade like they do in PostgreSQL

        The pragma has no effect inside a transaction, and the driver always has one open
        """
        cursor = connection.cursor()
        for statement in ("COMMIT", "PRAGMA foreign_keys = ON", "BEGIN"):
            cursor.execute(statement)
        cursor.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
async def session_factory(
    test_engine
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """
    Per test session factory with transaction rollback for isolation
    Commits become savepoints that rollback with test
    """
    async with test_engine.connect() as conn:
        await conn.begin()

        yield async_sessionmaker(
            bind = conn,
            autoflush = False,
            expire_on_commit = False,
            join_transaction_mode = "create_savepoint",
        )

        await conn.rollback()


@pytest.fixture
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """
    Session for arranging and checking test data
    """
    async with session_factory() as session:
        yield session


@pytest.fixture
def app(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> FastAPI:
    """
    Application whose requests commit and roll back like production
    """
    monkeypatch.setattr(sessionmanager, "_async_sessionmaker", session_factory)
    limiter.reset()
    return create_app()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """
    Async HTTP client for the application
    """
    async with AsyncClient(
            transport = ASGITransport(app = app,
                                      root_path = ROOT_PATH),
            base_url = "http://test",
    ) as ac:
        yield ac


@pytest.fixture
async def strict_client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """
    Client that gets the 500 a server would send, not the exception behind it
    """
    async with AsyncClient(
            transport = ASGITransport(app = app,
                                      raise_app_exceptions = False),
            base_url = "http://test",
    ) as ac:
        yield ac


@pytest.fixture
async def proxied_client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """
    Client on the far side of nginx, with the proxy trust compose configures
    """
    compose_file = PROJECT_ROOT / "compose.yml"
    if not compose_file.is_file():
        pytest.skip("compose.yml is not here, the dev container only has backend/")

    compose = yaml.safe_load(compose_file.read_text())
    environment = dict(
        entry.split("=",
                    1) for entry in compose["services"]["backend"]["environment"]
    )
    server = ProxyHeadersMiddleware(
        app,
        trusted_hosts = environment.get("FORWARDED_ALLOW_IPS",
                                        "127.0.0.1"),
    )
    async with AsyncClient(
            transport = ASGITransport(app = server,
                                      client = ("172.18.0.5",
                                                40000)),
            base_url = "http://test",
    ) as ac:
        yield ac


@pytest.fixture
def auth_headers(access_token: str) -> dict[str, str]:
    """
    Authorization headers for authenticated requests
    """
    return {"Authorization": f"Bearer {access_token}"}


@pytest.fixture
def admin_auth_headers(admin_access_token: str) -> dict[str, str]:
    """
    Authorization headers for admin requests
    """
    return {"Authorization": f"Bearer {admin_access_token}"}


class UserFactory:
    """
    Factory for creating test users
    """
    _counter = 0
    _hashes: ClassVar[dict[str, str]] = {}

    @classmethod
    async def create(
        cls,
        session: AsyncSession,
        *,
        email: str | None = None,
        password: str = "TestPass123",
        full_name: str | None = None,
        role: UserRole = UserRole.USER,
        is_active: bool = True,
        is_verified: bool = True,
    ) -> User:
        """
        Store a user, with an address of its own if none is given
        """
        cls._counter += 1
        if password not in cls._hashes:
            cls._hashes[password] = await hash_password(password)

        user = User(
            email = email or f"user{cls._counter}@test.com",
            hashed_password = cls._hashes[password],
            full_name = full_name or f"Test User {cls._counter}",
            role = role,
            is_active = is_active,
            is_verified = is_verified,
        )
        session.add(user)
        await session.flush()
        await session.refresh(user)
        return user

    @classmethod
    def reset(cls) -> None:
        """
        Start again with the address user1@test.com
        """
        cls._counter = 0


class RefreshTokenFactory:
    """
    Factory for creating test refresh tokens
    """
    @classmethod
    async def create(
        cls,
        session: AsyncSession,
        user: User,
        *,
        is_revoked: bool = False,
        expires_delta: timedelta = timedelta(days = 7),
    ) -> tuple[RefreshToken,
               str]:
        """
        Store a token as a session of its own and return it with its raw value
        """
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

        token = RefreshToken(
            user_id = user.id,
            token_hash = token_hash,
            family_id = uuid4(),
            expires_at = datetime.now(UTC) + expires_delta,
            is_revoked = is_revoked,
        )
        session.add(token)
        await session.flush()
        await session.refresh(token)
        return token, raw_token


class ProgramFactory:
    """
    Factory for creating test programs
    """
    @classmethod
    async def create(
        cls,
        session: AsyncSession,
        company: User,
        *,
        slug: str = "acme",
        rules: str | None = None,
        status: ProgramStatus = ProgramStatus.ACTIVE,
        visibility: ProgramVisibility = ProgramVisibility.PUBLIC,
    ) -> Program:
        """
        Store a program that is active and public unless a test says otherwise
        """
        program = Program(
            company_id = company.id,
            name = slug,
            slug = slug,
            rules = rules,
            status = status,
            visibility = visibility,
        )
        session.add(program)
        await session.flush()
        await session.refresh(program)
        return program


class ReportFactory:
    """
    Factory for creating test reports
    """
    @classmethod
    async def create(
        cls,
        session: AsyncSession,
        program: Program,
        researcher: User,
        **fields: Any,
    ) -> Report:
        """
        Store a report with a fixed title and text, and any other fields given
        """
        report = Report(
            program_id = program.id,
            researcher_id = researcher.id,
            title = "Stored XSS",
            description = "The comment field is not escaped",
            **fields,
        )
        session.add(report)
        await session.flush()
        await session.refresh(report)
        return report


def bearer(user: User) -> dict[str, str]:
    """
    Authorization headers for any user
    """
    token = create_access_token(user.id, user.token_version)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def test_user(db_session: AsyncSession) -> User:
    """
    Standard test user
    """
    return await UserFactory.create(db_session)


@pytest.fixture
async def admin_user(db_session: AsyncSession) -> User:
    """
    Admin test user
    """
    return await UserFactory.create(
        db_session,
        email = "admin@test.com",
        role = UserRole.ADMIN,
    )


@pytest.fixture
async def inactive_user(db_session: AsyncSession) -> User:
    """
    Inactive test user
    """
    return await UserFactory.create(
        db_session,
        email = "inactive@test.com",
        is_active = False,
    )


@pytest.fixture
def access_token(test_user: User) -> str:
    """
    Valid access token for test_user
    """
    return create_access_token(test_user.id, test_user.token_version)


@pytest.fixture
def admin_access_token(admin_user: User) -> str:
    """
    Valid access token for admin_user
    """
    return create_access_token(admin_user.id, admin_user.token_version)


@pytest.fixture
async def refresh_token_pair(
    db_session: AsyncSession,
    test_user: User,
) -> tuple[RefreshToken,
           str]:
    """
    Refresh token DB record and raw token string
    """
    return await RefreshTokenFactory.create(db_session, test_user)


@pytest.fixture
async def expired_refresh_token_pair(
    db_session: AsyncSession,
    test_user: User,
) -> tuple[RefreshToken,
           str]:
    """
    Expired refresh token for testing
    """
    return await RefreshTokenFactory.create(
        db_session,
        test_user,
        expires_delta = timedelta(days = -1),
    )


@pytest.fixture
async def revoked_refresh_token_pair(
    db_session: AsyncSession,
    test_user: User,
) -> tuple[RefreshToken,
           str]:
    """
    Revoked refresh token for testing
    """
    return await RefreshTokenFactory.create(
        db_session,
        test_user,
        is_revoked = True,
    )


@pytest.fixture(autouse = True)
def reset_factories():
    """
    Reset factory counters between tests
    """
    yield
    UserFactory.reset()
