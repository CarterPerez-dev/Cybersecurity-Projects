"""
©AngelaMos | 2026
conftest.py
"""

import atexit
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from typing import Any

import bcrypt
import pytest
import requests
from fastapi.testclient import TestClient
from requests.adapters import HTTPAdapter

from tests.accounts import OWNER
from tests.fake_target import Clock, FakeTarget


DATABASE_DIR = tempfile.mkdtemp(prefix = "apisec-tests-")
atexit.register(shutil.rmtree, DATABASE_DIR)

os.environ.update(
    {
        "DATABASE_URL": f"sqlite:///{DATABASE_DIR}/test.db",
        "SECRET_KEY": secrets.token_hex(32),
        "DEBUG": "false",
    }
)

import config


config.settings = config.Settings(_env_file = None)

from core.database import Base, SessionLocal, engine
from core.security import create_access_token
from main import app
from repositories.user_repository import UserRepository
from routes import auth, scans
from scanners import base_scanner


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """
    Virtual clock for the scanners
    """
    fake = Clock()
    monkeypatch.setattr(base_scanner, "time", fake)
    return fake


@pytest.fixture
def target(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> FakeTarget:
    """
    Scan target that answers with the handler a test sets
    """
    fake = FakeTarget(clock)

    def send(
        adapter: HTTPAdapter,
        request: requests.PreparedRequest,
        **kwargs: Any,
    ) -> requests.Response:
        return fake.send(adapter, request, **kwargs)

    monkeypatch.setattr(HTTPAdapter, "send", send)
    return fake


@pytest.fixture
def client() -> Iterator[TestClient]:
    """
    API client on an empty database with unused rate limits
    """
    Base.metadata.drop_all(bind = engine)
    Base.metadata.create_all(bind = engine)
    auth.limiter.reset()
    scans.limiter.reset()

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def account(client: TestClient) -> dict[str, str]:
    """
    Authorization header of a user on the database of the client
    """
    password = OWNER["password"].encode()
    quick_hash = bcrypt.hashpw(password, bcrypt.gensalt(rounds = 4)).decode()

    with SessionLocal() as db:
        UserRepository.create_user(db, OWNER["email"], quick_hash)

    return {"Authorization": f"Bearer {create_access_token({'sub': OWNER['email']})}"}
