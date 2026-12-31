"""
©AngelaMos | 2026
conftest.py

Fixtures that every backend test builds on

One application serves the whole run, and each test starts with empty
databases. The other fixtures are the first steps that tests share.

Key exports:
  client, sign_in, analyst - requests without and with a session
  ingest, rule - send a log event, store a correlation rule
  drain - evaluates everything that is new in the log stream
  wait_until - gives another thread up to five seconds

Connects to:
  tests/__init__.py - points the application at test databases first
  correlation.py - drain runs its CorrelationEngine
"""

import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from mongoengine import get_db

from app import create_app
from app.config import settings
from app.core.auth import create_access_token, hash_password
from app.core.streaming import ensure_consumer_group, read_new
from app.engine.correlation import CorrelationEngine
from app.extensions import get_redis
from app.models.CorrelationRule import CorrelationRule
from app.models.User import User, UserRole


PASSWORD = "correct horse battery"
PASSWORD_HASH = hash_password(PASSWORD)

Headers = dict[str, str]


def wait_until(condition: Callable[[], bool]) -> None:
    """
    Give another thread a few seconds to get something done
    """
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "nothing happened"
        time.sleep(0.01)


@pytest.fixture(scope = "session")
def app() -> Iterator[Flask]:
    """
    The application on test databases that are dropped at the end
    """
    application = create_app()
    yield application
    database = get_db()
    database.client.drop_database(database.name)
    get_redis().flushdb()


@pytest.fixture(autouse = True)
def empty_databases(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Start every test without data, and never wait long for a stream
    """
    database = get_db()
    for name in database.list_collection_names():
        database[name].delete_many({})
    get_redis().flushdb()
    monkeypatch.setattr(settings, "STREAM_BLOCK_MS", 1)
    monkeypatch.setattr(settings, "SSE_BLOCK_MS", 1)
    monkeypatch.setattr(settings, "SSE_MAX_SECONDS", 5)


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    """
    HTTP client without a session
    """
    return app.test_client()


@pytest.fixture
def sign_in() -> Callable[..., Headers]:
    """
    Create an account and return the headers of its session
    """
    def _sign_in(name: str = "analyst", role: str = UserRole.ANALYST) -> Headers:
        user = User.create_user(name, f"{name}@example.com", PASSWORD_HASH, role)
        return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    return _sign_in


@pytest.fixture
def analyst(sign_in: Callable[..., Headers]) -> Headers:
    """
    Session of an ordinary user
    """
    return sign_in()


@pytest.fixture
def ingest(client: FlaskClient) -> Callable[..., dict[str, Any]]:
    """
    Send an event the way a log source does
    """
    def _ingest(**event: Any) -> dict[str, Any]:
        response = client.post("/v1/logs/ingest", json = event)
        assert response.status_code == 201, response.text
        return response.get_json()  # type: ignore[no-any-return]

    return _ingest


@pytest.fixture
def rule() -> Callable[..., CorrelationRule]:
    """
    Store a rule, by default five failed logins from one address
    """
    def _rule(rule_type: str = "threshold", **conditions: Any) -> CorrelationRule:
        defaults: dict[str, Any] = {"window_seconds": 300, "group_by": "source_ip"}
        if rule_type != "sequence":
            defaults |= {
                "threshold": 5,
                "event_filter": {
                    "event_type": "login_failure"
                },
            }
        stored = CorrelationRule(
            name = f"rule {CorrelationRule.objects.count()}",
            rule_type = rule_type,
            conditions = defaults | conditions,
            severity = "high",
        )
        stored.save()
        return stored

    return _rule


@pytest.fixture
def drain() -> Callable[..., None]:
    """
    Let an engine work through everything in the stream
    """
    def _drain(engine: CorrelationEngine | None = None) -> None:
        engine = engine or CorrelationEngine(threading.Event())
        ensure_consumer_group(settings.LOG_STREAM_KEY)
        while messages := read_new(settings.LOG_STREAM_KEY):
            engine.process(messages)

    return _drain
