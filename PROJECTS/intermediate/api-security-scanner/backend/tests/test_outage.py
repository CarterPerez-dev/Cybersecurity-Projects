"""
©AngelaMos | 2026
test_outage.py

Tests that a missing database is named, and in time

HangingPostgres speaks as much of the protocol as a test needs: it can take a
connection and say nothing, or let somebody in and never answer a question.
The limit is two seconds here.

Tests:
  a request gets a 503 with one line in the log, whether the database is gone,
    lets nobody in, or answers nothing
  only a connection without an answer is given up
  the health check names both states
  a request does not wait forever for a free connection
  a mistake in a query stays a mistake

Connects to:
  database.py - ImpatientConnection, build_engine(), and SessionLocal
  outage.py - the text of the answer
  conftest.py - client
  accounts.py - OWNER, who tries to log in
"""

import socket
import struct
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager, suppress

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.exc import ProgrammingError

from config import settings
from core.database import (
    ImpatientConnection,
    SessionLocal,
    build_engine,
    engine,
)
from core.outage import DATABASE_IS_AWAY
from main import app
from repositories.user_repository import UserRepository
from tests.accounts import OWNER


PATIENCE_SECONDS = 2
MOST_CONNECTIONS = 15
ENCRYPTION_REQUEST_BYTES = 8


def say(kind: bytes, text: bytes) -> bytes:
    """
    One message in the protocol of PostgreSQL
    """
    return kind + struct.pack("!i", len(text) + 4) + text


READY = say(b"Z", b"I")
SIGNED_IN = say(b"R", bytes(4)) + READY
DEADLOCK = say(b"E", b"SERROR\0C40P01\0Mdeadlock detected\0\0") + READY


class HangingPostgres:
    """
    Takes every connection, and says only what a test wants to hear
    """
    def __init__(self, greeting: bytes = b"", answer: bytes = b"") -> None:
        self.greeting = greeting
        self.answer = answer
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.guests: list[socket.socket] = []
        threading.Thread(target = self.welcome, daemon = True).start()

    def welcome(self) -> None:
        """
        Serve one guest after the other, until somebody hangs up
        """
        with suppress(OSError):
            while True:
                guest, _address = self.listener.accept()
                self.guests.append(guest)
                if self.greeting:
                    self.serve(guest)

    def serve(self, guest: socket.socket) -> None:
        """
        Refuse encryption, accept any name, and answer every question alike
        """
        while len(guest.recv(1024)) == ENCRYPTION_REQUEST_BYTES:
            guest.sendall(b"N")
        guest.sendall(self.greeting)
        while guest.recv(1024):
            guest.sendall(self.answer)

    def close(self) -> None:
        """
        Hang up on everybody, and end the wait for the next one
        """
        with suppress(OSError):
            self.listener.shutdown(socket.SHUT_RDWR)
        for connection in (self.listener, *self.guests):
            connection.close()


@pytest.fixture(autouse = True)
def little_patience(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A limit that a test can wait for
    """
    monkeypatch.setattr(settings, "DATABASE_PATIENCE_SECONDS", PATIENCE_SECONDS)


@contextmanager
def sessions_on(url: str) -> Iterator[Engine]:
    """
    Let the API use another database for a while
    """
    other = build_engine(url)
    SessionLocal.configure(bind = other)
    try:
        yield other
    finally:
        SessionLocal.configure(bind = engine)
        other.dispose()


@pytest.fixture(params = ["is stopped", "takes no name", "answers nothing"])
def client_without_database(request: pytest.FixtureRequest) -> Iterator[TestClient]:
    """
    API client whose database is gone, or hangs before or after the login
    """
    greeting = SIGNED_IN if request.param == "answers nothing" else b""
    with closing(HangingPostgres(greeting)) as postgres:
        if request.param == "is stopped":
            postgres.close()
        with sessions_on(f"postgresql+psycopg://me@127.0.0.1:{postgres.port}/db"):
            yield TestClient(app)


def test_a_request_says_in_time_that_the_database_is_away(
    client_without_database: TestClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    asked_at = time.monotonic()

    answer = client_without_database.post("/auth/login", json = OWNER)

    assert time.monotonic() - asked_at < PATIENCE_SECONDS + 1
    assert answer.status_code == 503
    assert answer.json() == {"detail": DATABASE_IS_AWAY}
    assert [
        record.levelname for record in caplog.records if record.name == "core.outage"
    ] == ["ERROR"]
    assert "\n" not in caplog.records[-1].getMessage()


@pytest.mark.parametrize(
    ("answer",
     "is_closed"),
    [(b"",
      True),
     (DEADLOCK,
      False)],
    ids = ["no answer",
           "an answer"],
)
def test_only_a_connection_without_an_answer_is_given_up(
    answer: bytes,
    is_closed: bool,
) -> None:
    with (
            closing(HangingPostgres(SIGNED_IN,
                                    answer)) as postgres,
            ImpatientConnection.connect(host = "127.0.0.1",
                                        port = postgres.port,
                                        user = "me") as connection,
    ):
        with pytest.raises(psycopg.OperationalError):
            connection.execute("SELECT 1")

        assert connection.closed is is_closed


def test_the_health_check_names_a_database_that_is_away(
    client_without_database: TestClient,
) -> None:
    answer = client_without_database.get("/health")

    assert answer.status_code == 200
    assert answer.json() == {"status": "healthy", "database": "unreachable"}


def test_the_health_check_names_a_database_that_is_there(client: TestClient) -> None:
    assert client.get("/health").json() == {"status": "healthy", "database": "ok"}


def test_a_request_does_not_wait_forever_for_a_free_connection(
    client: TestClient,
) -> None:
    with sessions_on(str(engine.url)) as busy:
        with ExitStack() as in_use:
            for _ in range(MOST_CONNECTIONS):
                in_use.enter_context(busy.connect())
            asked_at = time.monotonic()

            assert client.post("/auth/login", json = OWNER).status_code == 503
            assert time.monotonic() - asked_at < PATIENCE_SECONDS + 1

        assert client.post("/auth/login", json = OWNER).status_code == 401


def test_a_mistake_in_a_query_is_not_called_an_outage(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def ask_for_a_column_that_is_not_there(*_question: object) -> None:
        raise ProgrammingError("SELECT nothing", {}, Exception("no such column"))

    monkeypatch.setattr(
        UserRepository,
        "get_by_email",
        ask_for_a_column_that_is_not_there,
    )

    with pytest.raises(ProgrammingError):
        client.post("/auth/login", json = OWNER)
