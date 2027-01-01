"""
©AngelaMos | 2026
conftest.py

Fixtures for the backend tests, and the settings they run with

config.settings is replaced before anything else of the backend is imported,
because database.py reads it on import. The database is a SQLite file in a
temporary folder that enforces foreign keys, the signing key is random,
passwords take the least work that bcrypt allows, and the .env file of the
project is left out.

Key exports:
  client - API on an empty database
  account, neighbor - headers of two users on it
  target, clock - stand-ins for the network and the time of a scanner
  certificate - lets a test start an HTTPS server of its own

Connects to:
  fake_target.py - FakeTarget and Clock
  accounts.py - OWNER is the user behind account, NEIGHBOR the other one
  config.py, main.py - the settings to replace, and the app to test
"""

import atexit
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from fastapi.testclient import TestClient
from requests.adapters import HTTPAdapter
from sqlalchemy import event

from tests.accounts import NEIGHBOR, OWNER
from tests.fake_target import Clock, FakeTarget


DATABASE_DIR = tempfile.mkdtemp(prefix = "apisec-tests-")
atexit.register(shutil.rmtree, DATABASE_DIR)

os.environ.update(
    {
        "DATABASE_URL": f"sqlite:///{DATABASE_DIR}/test.db",
        "SECRET_KEY": secrets.token_hex(32),
        "BCRYPT_ROUNDS": "4",
        "DEBUG": "false",
    }
)

import config


config.settings = config.Settings(_env_file = None)

from core.database import Base, SessionLocal, engine
from core.rate_limit import limiter
from core.security import create_access_token, hash_password
from main import app
from repositories.user_repository import UserRepository
from scanners import base_scanner


@event.listens_for(engine, "connect")
def enforce_foreign_keys(connection: Any, _record: Any) -> None:
    """
    Make SQLite refuse and delete rows the way PostgreSQL does
    """
    connection.execute("PRAGMA foreign_keys = ON")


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
    limiter.reset()

    with TestClient(app) as test_client:
        yield test_client


def open_account(credentials: dict[str, str]) -> dict[str, str]:
    """
    Create a user and log in
    """
    hashed_password = hash_password(credentials["password"])

    with SessionLocal() as db:
        user = UserRepository.create_user(db, credentials["email"], hashed_password)
        token = create_access_token({"sub": str(user.id), "email": user.email})

    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def account(client: TestClient) -> dict[str, str]:
    """
    Authorization header of a user on the database of the client
    """
    return open_account(OWNER)


@pytest.fixture
def neighbor(client: TestClient) -> dict[str, str]:
    """
    Authorization header of another user on the same database
    """
    return open_account(NEIGHBOR)


@pytest.fixture
def certificate(tmp_path: Path) -> Path:
    """
    Key and self-signed certificate of api.test
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "api.test")])
    names = x509.SubjectAlternativeName([x509.DNSName("api.test")])
    now = datetime.now(UTC)

    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name)
    builder = builder.public_key(key.public_key()).serial_number(1)
    builder = builder.not_valid_before(now - timedelta(days = 1))
    builder = builder.not_valid_after(now + timedelta(days = 1))
    builder = builder.add_extension(names, critical = False)

    file = tmp_path / "api.pem"
    file.write_bytes(
        key.private_bytes(Encoding.PEM,
                          PrivateFormat.PKCS8,
                          NoEncryption())
    )
    with file.open("ab") as pem:
        pem.write(builder.sign(key, hashes.SHA256()).public_bytes(Encoding.PEM))

    return file
