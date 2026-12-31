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
  wait_until - gives another thread time to get something done
  logged - the lines the application has written, or those about something
  redis_at, closed_port - play an outage of Redis with the real clients

Connects to:
  tests/__init__.py - points the application at test databases first
  extensions.py - the client redis_at leads elsewhere, and redis_watch
  rate_limiting.py - the limiter has a client of its own
  streaming.py - drain reads the stream, and no test inherits an outage
  correlation.py - drain runs its CorrelationEngine
"""

import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
import redis
from flask import Flask
from flask.testing import FlaskClient
from mongoengine import get_db

from app import create_app
from app.config import settings
from app.core.auth import create_access_token, hash_password
from app.core.rate_limiting import limiter
from app.core.streaming import ensure_consumer_group, publishing, read_new
from app.engine.correlation import CorrelationEngine
from app.extensions import get_redis, redis_watch
from app.models.CorrelationRule import CorrelationRule
from app.models.User import User, UserRole


PASSWORD = "correct horse battery"
PASSWORD_HASH = hash_password(PASSWORD)
PATIENCE = 20

Headers = dict[str, str]


def wait_until(condition: Callable[[], bool]) -> None:
    """
    Give another thread the time to get something done, also on a slow machine
    """
    deadline = time.monotonic() + PATIENCE
    while not condition():
        assert time.monotonic() < deadline, "nothing happened"
        time.sleep(0.01)


def logged(capsys: pytest.CaptureFixture[str], *events: str) -> list[dict[str, Any]]:
    """
    Return the log lines since the last look, all of them or those about some events
    """
    printed = capsys.readouterr().out.splitlines()
    lines = [json.loads(line) for line in printed if line.startswith("{")]
    return [line for line in lines if not events or line["event"] in events]


def closed_port() -> int:
    """
    Return a port that nobody listens on
    """
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return listener.getsockname()[1]  # type: ignore[no-any-return]


@contextmanager
def redis_at(port: int, host: str = "127.0.0.1") -> Iterator[None]:
    """
    Let the application talk to another Redis for as long as the block lasts
    """
    address = {"host": host, "port": port, "db": 0}
    with pytest.MonkeyPatch.context() as outage:
        outage.setattr(settings, "REDIS_URL", f"redis://{host}:{port}")
        for user in (get_redis(), limiter.storage.storage):
            own = user.connection_pool
            other = redis.ConnectionPool(
                own.connection_class,
                **(own.connection_kwargs | address),
            )
            outage.setattr(user, "connection_pool", other)
        yield
    with pytest.MonkeyPatch.context() as slow_machine:
        slow_machine.setattr(settings, "DATABASE_TIMEOUT_SECONDS", PATIENCE)
        wait_until(lambda: not redis_watch.is_away)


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
    wait_until(lambda: not redis_watch.is_away)
    database = get_db()
    for name in database.list_collection_names():
        database[name].delete_many({})
    get_redis().flushdb()
    limiter.storage.own_memory.reset()
    for outage in (limiter.storage.outage, publishing):
        outage.worked()
    monkeypatch.setattr(settings, "REDIS_RETRY_SECONDS", 0.05)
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
