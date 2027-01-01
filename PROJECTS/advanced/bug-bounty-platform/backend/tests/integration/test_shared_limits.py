"""
©AngelaMos | 2026
test_shared_limits.py

Tests that all workers count together in Redis, and alone while it is away

start_worker builds a limiter the way a worker does when it starts, and
lets it count for the app. Several of them share nothing but Redis, which
is a small server inside the test. Asleep it is like a container that was
paused. Without a name it is like one that was stopped, because the lookup
then takes longer than anybody waits. A worker of a test is patient. Only
where Redis is away, its limit is set to a moment.

Tests:
  A quota is the same for all workers, and an answer says what is left of it
  Only the first request waits when Redis is away, and every limit holds
  Whoever has used up a quota gets no new one when Redis goes away
  A refusal lasts for the rest of the window, whoever counts
  Redis is lost once, however many requests notice it at the same moment
  Redis is asked again once it counts in time, and the log says so once

Connects to:
  rate_limit.py - SharedStorage, and the limiter whose counters are replaced
  redis_server.py - the Redis of the tests
  conftest.py - client and test_user
"""

import asyncio
import socket
import threading
import time
from collections.abc import Callable, Iterator
from importlib.util import find_spec, module_from_spec
from types import ModuleType
from typing import Any

import pytest
from httpx import AsyncClient, Response
from structlog.testing import capture_logs

from config import settings
from core.rate_limit import SEARCH, limiter
from user.User import User
from ..redis_server import RedisServer


URL_LOGIN = "/v1/auth/login"
URL_PROGRAMS = "/v1/programs"
URL_HEALTH = "/health"

DEFAULT_LIMIT = int(settings.RATE_LIMIT_DEFAULT.split("/")[0])
LOGIN_LIMIT = int(settings.RATE_LIMIT_AUTH.split("/")[0])
HALF_A_WINDOW = 30

LOCALHOST = "127.0.0.1"
REDIS_HOST = "redis.invalid"

A_MOMENT = 0.05
PATIENCE = 30
FAR_TOO_LONG = 3600
SEVERAL = 4

OUT_OF_MEMORY = "OOM command not allowed when used memory > 'maxmemory'."

StartWorker = Callable[[], ModuleType]


@pytest.fixture
def redis_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[RedisServer]:
    """
    Redis of one test, which is found under a name
    """
    find_address = socket.getaddrinfo

    with RedisServer() as server:

        def find(host: Any, *args: Any, **options: Any) -> Any:
            if host == REDIS_HOST:
                server.is_known.wait(PATIENCE)
                host = LOCALHOST
            return find_address(host, *args, **options)

        monkeypatch.setattr(socket, "getaddrinfo", find)
        yield server


@pytest.fixture
def start_worker(
    redis_server: RedisServer,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[StartWorker]:
    """
    Let a worker count that has just been started, until the next one is

    At the end Redis is well again, so that no worker goes on looking for it
    """
    url = f"redis://{REDIS_HOST}:{redis_server.port}"
    monkeypatch.setattr(settings, "REDIS_URL", url)
    monkeypatch.setattr("config.REDIS_TIMEOUT_SECONDS", PATIENCE)
    monkeypatch.setattr("config.REDIS_RETRY_SECONDS", A_MOMENT)
    running = set(threading.enumerate())

    def start() -> ModuleType:
        spec = find_spec("core.rate_limit")
        worker = module_from_spec(spec)
        spec.loader.exec_module(worker)
        for part in ("_storage", "_limiter"):
            monkeypatch.setattr(limiter, part, getattr(worker.limiter, part))
        return worker

    yield start

    redis_server.recover()
    for thread in set(threading.enumerate()) - running:
        if thread.name == SEARCH:
            thread.join(PATIENCE)


async def read_programs(client: AsyncClient, times: int) -> list[Response]:
    """
    Open the public list again and again
    """
    return [await client.get(URL_PROGRAMS) for _ in range(times)]


def codes(responses: list[Response]) -> list[int]:
    """
    Status codes of several answers
    """
    return [response.status_code for response in responses]


def quota_left(responses: list[Response]) -> list[int]:
    """
    What several answers say about the requests that are left
    """
    return [int(response.headers["X-RateLimit-Remaining"]) for response in responses]


def wait_until(is_reached: Callable[[], bool]) -> None:
    """
    Wait for something that happens in another thread
    """
    end = time.monotonic() + PATIENCE
    while not is_reached():
        assert time.monotonic() < end
        time.sleep(A_MOMENT)


@pytest.mark.asyncio
async def test_quota_is_the_same_for_all_workers(
    client: AsyncClient,
    start_worker: StartWorker,
):
    """
    A visitor cannot choose the worker, and does not get a quota from each of them
    """
    start_worker()
    first = await read_programs(client, 2)
    start_worker()
    second = await read_programs(client, DEFAULT_LIMIT - 1)

    assert codes(first + second) == [200] * DEFAULT_LIMIT + [429]
    assert quota_left(first + second) == [*range(DEFAULT_LIMIT - 1, -1, -1), 0]


@pytest.mark.asyncio
@pytest.mark.parametrize("trouble", ["is_awake", "is_known"])
async def test_only_the_first_request_waits_for_a_redis_that_is_away(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
    trouble: str,
):
    """
    It is counted all the same, and none after it asks for as long as Redis is away
    """
    getattr(redis_server, trouble).clear()
    worker = start_worker()

    async with asyncio.timeout(PATIENCE):
        worker.REDIS_TIMEOUT_SECONDS = A_MOMENT
        first = await read_programs(client, 1)
        worker.REDIS_TIMEOUT_SECONDS = FAR_TOO_LONG
        others = await read_programs(client, DEFAULT_LIMIT)

    assert codes(first + others) == [200] * DEFAULT_LIMIT + [429]
    assert quota_left(first + others) == [*range(DEFAULT_LIMIT - 1, -1, -1), 0]


@pytest.mark.asyncio
async def test_passwords_cannot_be_guessed_while_redis_is_away(
    client: AsyncClient,
    test_user: User,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    The stricter limit is counted in another way than the default one, and holds as well
    """
    redis_server.is_awake.clear()
    start_worker().REDIS_TIMEOUT_SECONDS = A_MOMENT
    form = {"username": test_user.email, "password": "WrongPassword123"}

    guesses = [
        await client.post(URL_LOGIN,
                          data = form) for _ in range(LOGIN_LIMIT + 1)
    ]

    assert codes(guesses) == [401] * LOGIN_LIMIT + [429]
    assert int(guesses[-1].headers["Retry-After"]) > 0


@pytest.mark.asyncio
async def test_nobody_gets_a_new_quota_when_redis_goes_away(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    A worker goes on from what Redis has told it last
    """
    worker = start_worker()
    before = await read_programs(client, DEFAULT_LIMIT - 1)

    redis_server.is_awake.clear()
    worker.REDIS_TIMEOUT_SECONDS = A_MOMENT
    after = await read_programs(client, 2)

    assert codes(before + after) == [200] * DEFAULT_LIMIT + [429]


@pytest.mark.asyncio
async def test_nobody_is_refused_for_longer_than_the_rest_of_the_window(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    A worker knows from Redis when a window ends, and keeps to it when it counts alone
    """
    worker = start_worker()
    await read_programs(client, 1)
    redis_server.let_windows_end_in(HALF_A_WINDOW)
    together = await read_programs(client, DEFAULT_LIMIT)

    redis_server.is_awake.clear()
    worker.REDIS_TIMEOUT_SECONDS = A_MOMENT
    alone = await read_programs(client, 1)

    refusals = [together[-1], alone[-1]]
    assert codes(refusals) == [429, 429]
    for refusal in refusals:
        assert 0 < int(refusal.headers["Retry-After"]) <= HALF_A_WINDOW


@pytest.mark.asyncio
async def test_redis_is_lost_once_for_all_requests_under_way(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    One line says it in the log, and one thread is enough to look for it
    """
    redis_server.is_awake.clear()
    start_worker()

    with capture_logs() as lines:
        requests = [asyncio.create_task(client.get(URL_HEALTH)) for _ in range(SEVERAL)]
        await asyncio.to_thread(
            wait_until,
            lambda: len(redis_server.questions) >= SEVERAL,
        )
        redis_server.refusals["INCRBY"] = OUT_OF_MEMORY
        redis_server.is_awake.set()
        responses = await asyncio.gather(*requests)
        searches = [thread for thread in threading.enumerate() if thread.name == SEARCH]

    assert codes(responses) == [200] * SEVERAL
    assert [line["event"] for line in lines] == ["redis_lost"]
    assert len(searches) == 1


@pytest.mark.asyncio
async def test_workers_count_together_again_once_redis_is_back(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    Nobody has to restart anything, and the log shows from when until when it was away
    """
    redis_server.is_awake.clear()
    worker = start_worker()

    with capture_logs() as lines:
        worker.REDIS_TIMEOUT_SECONDS = A_MOMENT
        await read_programs(client, 2)
        worker.REDIS_TIMEOUT_SECONDS = PATIENCE
        redis_server.recover()
        wait_until(lambda: len(lines) > 1)
        await read_programs(client, DEFAULT_LIMIT)
        start_worker()
        [response] = await read_programs(client, 1)

    assert response.status_code == 429
    assert [line["event"] for line in lines] == ["redis_lost", "redis_back"]
    assert lines[0]["reason"] == "TimeoutError"


@pytest.mark.asyncio
async def test_redis_that_refuses_to_count_is_not_back(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    It is lost only once although it answers, and the log has what it said
    """
    redis_server.refusals["INCRBY"] = OUT_OF_MEMORY
    start_worker()

    with capture_logs() as lines:
        await read_programs(client, 1)
        wait_until(lambda: redis_server.transactions >= SEVERAL)
        responses = await read_programs(client, 1)

    assert codes(responses) == [200]
    assert [line["event"] for line in lines] == ["redis_lost"]
    assert "command not allowed when used memory" in lines[0]["reason"]


@pytest.mark.asyncio
async def test_redis_that_is_slower_than_a_request_waits_is_not_back(
    client: AsyncClient,
    start_worker: StartWorker,
    redis_server: RedisServer,
):
    """
    It would be lost again with the next request, and that would go on forever
    """
    redis_server.seconds_for_a_transaction = 2 * A_MOMENT
    start_worker().REDIS_TIMEOUT_SECONDS = A_MOMENT

    with capture_logs() as lines:
        await read_programs(client, 1)
        wait_until(lambda: redis_server.transactions >= SEVERAL)

    assert [line["event"] for line in lines] == ["redis_lost"]


def test_redis_can_be_encrypted(
    monkeypatch: pytest.MonkeyPatch,
    start_worker: StartWorker,
):
    """
    The settings accept such an address, so the limiter has to know it as well
    """
    monkeypatch.setattr(settings, "REDIS_URL", f"rediss://{REDIS_HOST}")

    worker = start_worker()

    assert isinstance(vars(limiter)["_storage"], worker.SharedStorage)
