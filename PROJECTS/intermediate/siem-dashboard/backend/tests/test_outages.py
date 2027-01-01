"""
©AngelaMos | 2026
test_outages.py

Tests for databases that are gone, hang, or come back

The dead_port fixture is a port nobody listens on, and one that accepts a
connection and never says a word. mongo_at and redis_at connect the
application to such a port, so the real driver has to find out. slow_names
is a name service that lets everybody wait who asks for Redis, and
paused_redis a server that answers until it is paused, and late if a test
wants that. The tests count how often somebody asks or waits, or measure it
with limits that are far apart, because a slow machine must not decide the
result.

Tests:
  MongoDB - every request notices that it is missing, queries may take longer
  Slow operations - reads and writes that MongoDB gives up on are a 504
  Redis - only one request waits for it, in all, and it is found again
  Slow Redis - a request has one time limit for all of its commands, and Redis
    is not back before it keeps that limit
  Limits - nginx waits longer than the backend
  Indexes - created once MongoDB is back, one refusal does not cost the others
  Rate limits - counted in memory when Redis is gone or refuses, also from the
    middle of a request, and the log says so
  Setup - the tests refuse to guess which servers they may empty

Connects to:
  extensions.py - init_mongo, redis_watch, and how Redis is connected
  endpoint.py - the time a signed-in request has for its queries
  Base.py - creates the indexes of every model
  rate_limiting.py - what the limiter does without Redis
  conf/nginx/prod.nginx - how long nginx waits for the backend
"""

import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from typing import Any

import pymongo
import pytest
import redis
from flask import Flask
from limits.storage import RedisStorage
from mongoengine import disconnect, get_db
from pymongo import MongoClient
from pymongo.errors import (
    AutoReconnect,
    ExecutionTimeout,
    NetworkTimeout,
    PyMongoError,
)
from redis.connection import SSLConnection
from redis.exceptions import BusyLoadingError, OutOfMemoryError, ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.config import settings
from app.core.auth import create_access_token
from app.core.errors import ConflictError
from app.core.rate_limiting import limiter
from app.extensions import (
    QUESTIONS_OF_A_REQUEST,
    RedisWatch,
    get_redis,
    init_mongo,
    redis_options,
    redis_watch,
)
from app.models.LogEvent import LogEvent
from app.models.User import User
from tests.conftest import (
    PASSWORD,
    PASSWORD_HASH,
    PATIENCE,
    closed_port,
    logged,
    redis_at,
    wait_until,
)


NOBODY = "0" * 24
SHORT = 0.3
FAR_TOO_LONG = 10
QUERY_LIMIT = 60
UNKNOWN_HOST = "siem-redis.invalid"
MANY = 30
REPORTS = {
    "redis_lost": "warning",
    "limits_per_process": "warning",
    "redis_back": "info",
    "limits_shared": "info",
}

find_address = socket.getaddrinfo


@pytest.fixture
def silent_port() -> Iterator[int]:
    """
    A port that accepts connections and never answers
    """
    with socket.create_server(("127.0.0.1", 0)) as listener:
        yield listener.getsockname()[1]


@pytest.fixture(params = ["gone", "hanging"])
def dead_port(request: pytest.FixtureRequest, silent_port: int) -> int:
    """
    The port of a server that is gone, and of one that hangs
    """
    return silent_port if request.param == "hanging" else closed_port()


@pytest.fixture
def mongo_at(app: Flask, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """
    Connect the application to another port until the test is over
    """
    def _mongo_at(port: int) -> None:
        disconnect()
        with monkeypatch.context() as address:
            address.setitem(
                app.config,
                "MONGO_URI",
                f"mongodb://127.0.0.1:{port}/siem",
            )
            init_mongo(app)

    yield _mongo_at
    disconnect()
    init_mongo(app)


class SlowNames:
    """
    A name service that lets everybody wait who asks for one host
    """
    def __init__(self) -> None:
        self.searches: list[str] = []
        self.answer = threading.Event()

    def find(self, host: str, *args: Any, **options: Any) -> Any:
        if host != UNKNOWN_HOST:
            return find_address(host, *args, **options)
        self.searches.append(host)
        self.answer.wait(FAR_TOO_LONG)
        return find_address("127.0.0.1", *args, **options)


@pytest.fixture
def slow_names(monkeypatch: pytest.MonkeyPatch) -> Iterator[SlowNames]:
    """
    Let the search for Redis take much longer than anybody may wait
    """
    names = SlowNames()
    monkeypatch.setattr(socket, "getaddrinfo", names.find)
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", SHORT)
    yield names
    names.answer.set()


def seconds(action: Callable[[], Any]) -> float:
    began = time.monotonic()
    action()
    return time.monotonic() - began


def test_every_request_notices_a_missing_database_in_time(
    dead_port: int,
    mongo_at,
    client,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", SHORT)
    monkeypatch.setattr(settings, "MONGO_QUERY_SECONDS", QUERY_LIMIT)
    mongo_at(dead_port)
    session = {"Authorization": f"Bearer {create_access_token(NOBODY)}"}
    account = {"username": "alice", "password": PASSWORD}

    def log_in() -> None:
        response = client.post("/v1/auth/login", json = account)
        assert response.status_code == 503
        assert response.get_json()["message"] == "The database cannot be reached"

    def read_logs() -> None:
        assert client.get("/v1/logs", headers = session).status_code == 503

    def check_health() -> None:
        response = client.get("/health")
        assert response.status_code == 503
        assert response.get_json() == {"mongo": False, "redis": True}

    for request in (log_in, read_logs, check_health) * 2:
        assert seconds(request) < FAR_TOO_LONG, request.__name__


def test_the_queries_of_a_request_share_a_longer_time_limit(
    silent_port: int,
    client,
    analyst,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "MONGO_QUERY_SECONDS", 1)
    hanging: MongoClient[Any] = MongoClient("127.0.0.1", silent_port, timeoutMS = 1)
    waited = []

    def ask() -> None:
        with pytest.raises(PyMongoError):
            hanging.siem.command("ping")

    def ask_twice(limit: int) -> None:
        waited.extend([seconds(ask), seconds(ask)])
        hanging.siem.command("ping")

    monkeypatch.setattr(LogEvent, "top_sources", ask_twice)
    response = client.get("/v1/dashboard/top-sources", headers = analyst)
    hanging.close()

    assert response.status_code in (503, 504)
    first, second = waited
    assert first > SHORT
    assert second < first / 2


def test_a_query_that_takes_too_long_is_not_a_missing_database(
    client,
    analyst,
    monkeypatch,
) -> None:
    def take_too_long(limit: int) -> None:
        raise NetworkTimeout("timed out")

    monkeypatch.setattr(LogEvent, "top_sources", take_too_long)
    response = client.get("/v1/dashboard/top-sources", headers = analyst)
    assert response.status_code == 504
    assert response.get_json()["message"] == "The database took too long to answer"


@pytest.mark.parametrize(
    ("operation",
     "method",
     "path",
     "body"),
    [
        ("aggregate",
         "GET",
         "dashboard/severity-breakdown",
         None),
        ("insert_one",
         "POST",
         "logs/ingest",
         {
             "source_type": "auth"
         }),
        ("update_one",
         "PATCH",
         "rules/{rule}",
         {
             "enabled": False
         }),
        ("delete_many",
         "DELETE",
         "rules/{rule}",
         None),
    ],
)
def test_an_operation_that_mongodb_gives_up_on_is_too_slow_and_no_crash(
    operation: str,
    method: str,
    path: str,
    body: Any,
    client,
    analyst,
    rule,
    monkeypatch,
    capsys,
) -> None:
    def give_up(*_: Any, **__: Any) -> None:
        raise ExecutionTimeout("operation exceeded time limit", 50)

    target = f"/v1/{path.format(rule = rule().id)}"
    monkeypatch.setattr(type(get_db().log_events), operation, give_up)
    response = client.open(target, method = method, json = body, headers = analyst)

    assert response.status_code == 504
    assert response.get_json()["message"] == "The database took too long to answer"
    [report] = logged(capsys, "database_unavailable", "unhandled_error")
    assert report["event"] == "database_unavailable"


REQUESTS: dict[str,
               tuple[Any,
                     int]] = {
                         "POST /v1/auth/login": (
                             {
                                 "username": "nobody",
                                 "password": "wrong"
                             },
                             401,
                         ),
                         "POST /v1/logs/ingest": ({
                             "source_type": "auth"
                         },
                                                  201),
                         "GET /v1/dashboard": (None,
                                               200),
                         "GET /v1/logs/stream": (None,
                                                 503),
                         "GET /v1/alerts/stream": (None,
                                                   503),
                         "GET /health": (None,
                                         503),
                     }


@pytest.mark.parametrize("first", list(REQUESTS))
def test_only_one_request_waits_for_a_redis_that_nobody_can_find(
    first: str,
    slow_names: SlowNames,
    client,
    analyst,
    monkeypatch,
) -> None:
    def send(request: str) -> None:
        method, path = request.split()
        body, status = REQUESTS[request]
        answer = client.open(path, method = method, json = body, headers = analyst)
        assert answer.status_code == status, request

    with redis_at(closed_port(), host = UNKNOWN_HOST):
        assert seconds(partial(send, first)) < FAR_TOO_LONG

        monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", FAR_TOO_LONG)
        for request in REQUESTS:
            assert seconds(partial(send, request)) < FAR_TOO_LONG, request
        by_the_request_and_by_the_watch = 2
        assert len(slow_names.searches) <= by_the_request_and_by_the_watch
        slow_names.answer.set()


class PausedRedis(socketserver.ThreadingTCPServer):
    """
    A server that says OK to every command, late if told to, and nothing once paused
    """
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Conversation)
        self.is_paused = False
        self.takes = 0.0
        self.is_over = threading.Event()
        self.left_waiting: set[Any] = set()
        self.commands: list[bytes] = []


class Conversation(socketserver.StreamRequestHandler):
    """
    What such a server has to say to one of its connections
    """
    server: PausedRedis

    def handle(self) -> None:
        while words := self.rfile.readline()[1 :]:
            command = []
            for _ in range(int(words)):
                length = int(self.rfile.readline()[1 :])
                command.append(self.rfile.read(length + len(b"\r\n")).strip())
            self.server.commands.append(command[0])
            if self.server.is_paused:
                self.server.left_waiting.add(self.client_address)
                self.server.is_over.wait(FAR_TOO_LONG)
                return
            self.server.is_over.wait(self.server.takes)
            self.wfile.write(b"+OK\r\n")


@pytest.fixture
def paused_redis() -> Iterator[PausedRedis]:
    """
    A server that can be paused, for as long as the test lasts
    """
    with PausedRedis() as server:
        threading.Thread(target = server.serve_forever, daemon = True).start()
        yield server
        server.is_over.set()
        server.shutdown()


@contextmanager
def the_watch_looking_elsewhere() -> Iterator[None]:
    """
    Let redis_watch ask a port where nobody is, so that only requests ask Redis
    """
    with pytest.MonkeyPatch.context() as elsewhere:
        nowhere = f"redis://127.0.0.1:{closed_port()}"
        elsewhere.setattr(settings, "REDIS_URL", nowhere)
        yield


@pytest.mark.parametrize("was_there", [False, True])
def test_a_request_waits_only_once_for_a_redis_that_hangs(
    was_there: bool,
    paused_redis: PausedRedis,
    client,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", 3 * SHORT)
    with redis_at(paused_redis.server_address[1]), the_watch_looking_elsewhere():
        if was_there:
            for user in (get_redis(), limiter.storage.storage):
                user.ping()
        paused_redis.is_paused = True
        answer = client.post("/v1/logs/ingest", json = {"source_type": "auth"})
        assert answer.status_code == 201
        assert len(paused_redis.left_waiting) == 1
    assert LogEvent.objects(is_waiting = True).count() == 1


def test_all_commands_of_a_request_share_one_time_limit(
    paused_redis: PausedRedis,
    client,
    monkeypatch,
) -> None:
    def commands_of(requests: int) -> int:
        paused_redis.commands.clear()
        port = paused_redis.server_address[1]
        with redis_at(port), the_watch_looking_elsewhere():
            for _ in range(requests):
                answer = client.post("/v1/logs/ingest", json = {"source_type": "auth"})
                assert answer.status_code == 201
            return len(paused_redis.commands)

    assert commands_of(requests = 1) > 4
    limit = 3 * SHORT
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", limit)
    paused_redis.takes = 0.4 * limit
    assert commands_of(requests = 2) < 4, "any two answers would be in time"
    assert LogEvent.objects(is_waiting = True).count() == 2


def test_finding_redis_takes_from_the_same_time_limit(
    slow_names: SlowNames,
    paused_redis: PausedRedis,
    client,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", 4 * SHORT)
    paused_redis.takes = 2 * SHORT
    port = paused_redis.server_address[1]
    with redis_at(port, host = UNKNOWN_HOST), the_watch_looking_elsewhere():
        found = threading.Timer(3 * SHORT, slow_names.answer.set)
        found.start()
        answer = client.post("/v1/logs/ingest", json = {"source_type": "auth"})
        found.join()
        assert answer.status_code == 201
        assert len(paused_redis.commands) < 2


def test_whoever_waits_for_new_messages_has_the_limit_for_every_answer(
    app: Flask,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", 5 * SHORT)
    long_wait = int(2 * SHORT * 1000)
    with app.app_context():
        for _ in range(3):
            assert get_redis().xread({"quiet": "0-0"}, block = long_wait) == []
    assert not redis_watch.is_away


def test_redis_is_not_back_before_it_is_fast_enough_for_a_request(
    paused_redis: PausedRedis,
    client,
    monkeypatch,
    capsys,
) -> None:
    def has_looked_twice() -> bool:
        return paused_redis.commands.count(b"PING") > QUESTIONS_OF_A_REQUEST

    limit = 3 * SHORT
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", limit)
    paused_redis.takes = limit / 5
    with redis_at(paused_redis.server_address[1]):
        client.post("/v1/logs/ingest", json = {"source_type": "auth"})
        wait_until(lambda: has_looked_twice() or not redis_watch.is_away)
        [report] = logged(capsys, "redis_lost", "redis_back")
        assert report["event"] == "redis_lost"
        paused_redis.takes = 0.0
    assert logged(capsys, "redis_back")


def test_the_watch_pauses_between_two_looks(monkeypatch) -> None:
    looks_and_pauses: list[Any] = []
    answers = iter([False, False, True])

    def look(*_: Any) -> bool:
        looks_and_pauses.append("look")
        return next(answers)

    monkeypatch.setattr(RedisWatch, "_answers", look)
    monkeypatch.setattr(time, "sleep", looks_and_pauses.append)
    RedisWatch()._look(1)
    pause = settings.REDIS_RETRY_SECONDS
    assert looks_and_pauses == ["look", pause, "look", pause, "look"]


def test_the_watch_asks_no_less_than_a_request_does(
    paused_redis: PausedRedis,
    client,
) -> None:
    with redis_at(paused_redis.server_address[1]):
        client.post("/v1/logs/ingest", json = {"source_type": "auth"})
        of_a_request = len(paused_redis.commands)
        assert redis_watch._answers(QUESTIONS_OF_A_REQUEST)
        assert len(paused_redis.commands) >= 2 * of_a_request


def test_the_engine_goes_on_with_a_redis_that_is_too_slow_for_requests(
    paused_redis: PausedRedis,
    monkeypatch,
) -> None:
    def has_looked_twice() -> bool:
        return paused_redis.commands.count(b"PING") > 1

    limit = 3 * SHORT
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", limit)
    with redis_at(paused_redis.server_address[1]):
        paused_redis.is_paused = True
        with pytest.raises(RedisTimeoutError):
            get_redis().ping()

        paused_redis.takes = limit / 2
        paused_redis.is_paused = False
        wait_until(lambda: has_looked_twice() or not redis_watch.is_away)
        assert redis_watch.is_away, "too slow for a single answer"

        paused_redis.takes = limit / 5
        wait_until(lambda: not redis_watch.is_away)


def test_a_connection_that_comes_too_late_is_closed(slow_names: SlowNames) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        late = redis.from_url(f"redis://{UNKNOWN_HOST}:{port}", **redis_options())
        with pytest.raises(RedisTimeoutError):
            late.ping()

        slow_names.answer.set()
        listener.settimeout(PATIENCE)
        connection, _ = listener.accept()
        connection.settimeout(PATIENCE)
        assert connection.recv(1) == b""
        connection.close()


def test_a_connection_that_broke_while_nobody_used_it_is_replaced(capsys) -> None:
    for user in (get_redis(), limiter.storage.storage):
        with redis.from_url(settings.REDIS_URL) as other:
            assert other.client_kill_filter(_id = user.client_id()) == 1
        assert user.ping()
    assert logged(capsys, "redis_lost") == []


@pytest.mark.parametrize(
    ("address",
     "is_encrypted"),
    [("redis://redis:6379",
      False),
     ("rediss://redis:6379",
      True)],
)
def test_an_encrypted_address_gets_an_encrypted_connection(
    address: str,
    is_encrypted: bool,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "REDIS_URL", address)
    client = redis.from_url(address, **redis_options())
    kind = client.connection_pool.connection_class
    assert issubclass(kind, SSLConnection) is is_encrypted


def test_nginx_waits_longer_than_a_request_can_take() -> None:
    config = Path(__file__).parents[2] / "conf" / "nginx" / "prod.nginx"
    if not config.exists():
        pytest.skip("only the backend is mounted here")
    waits = re.findall(r"proxy_read_timeout (\d+)s", config.read_text())
    for_redis = for_the_account = settings.DATABASE_TIMEOUT_SECONDS
    longest = for_redis + for_the_account + settings.MONGO_QUERY_SECONDS
    assert min(int(wait) for wait in waits) > longest


@pytest.fixture
def fresh_accounts() -> Iterator[Any]:
    """
    A collection without indexes that this process has not used yet
    """
    accounts = get_db().users
    accounts.drop_indexes()
    User._collection = None
    yield accounts
    accounts.delete_many({})
    User._collection = None


def test_names_are_unique_although_mongodb_came_up_late(fresh_accounts) -> None:
    def refuse() -> None:
        raise AutoReconnect("no primary")

    with pytest.MonkeyPatch.context() as outage:
        outage.setattr(User, "ensure_indexes", refuse)
        with pytest.raises(AutoReconnect):
            User.find_by_username("alice")

    User.create_user("alice", "alice@example.com", PASSWORD_HASH)
    with pytest.raises(ConflictError):
        User.create_user("alice", "other@example.com", PASSWORD_HASH)
    with pytest.raises(ConflictError):
        User.create_user("other", "alice@example.com", PASSWORD_HASH)


def test_two_equal_names_from_before_cost_only_the_index_on_names(
    fresh_accounts,
    client,
    capsys,
) -> None:
    for number, name in enumerate(("twin", "twin", "alice")):
        fresh_accounts.insert_one(
            {
                "username": name,
                "email": f"{number}@example.com",
                "password_hash": PASSWORD_HASH,
                "role": "analyst",
                "is_active": True,
            }
        )

    credentials = {"username": "alice", "password": PASSWORD}
    codes = [
        client.post("/v1/auth/login",
                    json = credentials).status_code for _ in range(2)
    ]

    assert codes == [200, 200]
    [report] = logged(capsys, "index_not_created")
    assert (report["level"], report["collection"]) == ("error", "users")
    assert report["index"] == "username_1"
    assert "E11000" in report["error"]
    with pytest.raises(ConflictError):
        User.create_user("other", "0@example.com", PASSWORD_HASH)


def test_the_indexes_have_a_time_limit_of_their_own(
    silent_port: int,
    fresh_accounts,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "MONGO_INDEX_SECONDS", 4 * SHORT)
    hanging: MongoClient[Any] = MongoClient(
        "127.0.0.1",
        silent_port,
        timeoutMS = FAR_TOO_LONG * 1000,
    )
    waited = []

    def ask() -> None:
        with pytest.raises(PyMongoError):
            hanging.siem.command("ping")

    monkeypatch.setattr(
        type(fresh_accounts),
        "create_indexes",
        lambda *_: waited.append(seconds(ask)),
    )
    with pymongo.timeout(SHORT):
        User._get_collection()
    hanging.close()
    assert 3 * SHORT < waited[0] < FAR_TOO_LONG


def log_in(client) -> int:
    """
    Send a sign-in that is counted, and refused before it costs a password check
    """
    return client.post("/v1/auth/login", json = {"username": "nobody"}).status_code


def test_sign_ins_stay_limited_while_redis_is_gone(
    dead_port: int,
    app: Flask,
    client,
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", SHORT)
    with redis_at(dead_port), ThreadPoolExecutor(MANY) as together:
        clients = [app.test_client() for _ in range(MANY)]
        codes = sorted(together.map(log_in, clients))
    assert codes == [422] * 10 + [429] * (MANY - 10)
    assert log_in(client) == 422
    assert get_redis().keys("LIMITS*")

    reports = [(line["event"], line["level"]) for line in logged(capsys, *REPORTS)]
    assert reports == list(REPORTS.items())


def test_a_request_gets_its_answer_although_redis_goes_away_in_the_middle(
    client,
    analyst,
    monkeypatch,
) -> None:
    top_sources = LogEvent.top_sources
    with ExitStack() as outage:

        def lose_redis_first(limit: int) -> Any:
            outage.enter_context(redis_at(closed_port()))
            return top_sources(limit)

        monkeypatch.setattr(LogEvent, "top_sources", lose_redis_first)
        answer = client.get("/v1/dashboard/top-sources", headers = analyst)
        assert redis_watch.is_away
    assert answer.status_code == 200
    assert int(answer.headers["X-RateLimit-Remaining"]) > 0


@pytest.mark.parametrize(
    "problem",
    [
        OutOfMemoryError("command not allowed when used memory > 'maxmemory'"),
        BusyLoadingError("Redis is loading the dataset in memory"),
        ResponseError("MISCONF Redis is unable to persist to disk"),
    ],
    ids = ["full",
           "loading",
           "cannot save"],
)
def test_a_redis_that_refuses_to_count_leaves_the_limits_on_and_two_lines(
    problem: Exception,
    client,
    monkeypatch,
    capsys,
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise problem

    with monkeypatch.context() as refusal:
        refusal.setattr(RedisStorage, "acquire_entry", refuse)
        answers = [client.post("/v1/auth/login", json = {}) for _ in range(12)]
    assert [answer.status_code for answer in answers] == [422] * 10 + [429] * 2
    left = [int(answer.headers["X-RateLimit-Remaining"]) for answer in answers]
    assert left == [*range(9, -1, -1), 0, 0], "read from where they are counted"

    assert log_in(client) == 422
    begin, end = logged(capsys, "limits_per_process", "limits_shared")
    assert (begin["event"], begin["level"]) == ("limits_per_process", "warning")
    assert begin["error"] == str(problem)
    assert (end["event"], end["level"]) == ("limits_shared", "info")


@pytest.mark.parametrize("variable", ["MONGO_URI", "REDIS_URL"])
def test_the_tests_refuse_to_guess_which_databases_to_empty(variable: str) -> None:
    environment = dict(os.environ)
    del environment[variable]
    run = subprocess.run(
        [sys.executable,
         "-m",
         "pytest",
         "--collect-only"],
        cwd = Path(__file__).parents[1],
        env = environment,
        capture_output = True,
        text = True,
        check = False,
    )
    assert run.returncode != 0
    assert f"{variable} is not set" in run.stdout + run.stderr
