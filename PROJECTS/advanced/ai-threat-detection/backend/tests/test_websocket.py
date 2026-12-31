"""
©AngelaMos | 2026
test_websocket.py

Tests that the alert WebSocket relays what is published to
Redis, to nobody but the dashboard and holders of the API key,
and that a connection ends without a trace

The relay waits for messages a limited time and starts over,
because the Redis client ends any longer wait with an error.
An alert that comes after several such rounds has to arrive
like the first one. Dashboards are opened and closed all day,
so none may leave an error in the log, a task, or a Redis
connection behind. Without Redis there are no alerts, and
the dashboard has to learn that by losing its connection

A browser lets any page open a WebSocket to any address, and
says which page it was. A page of another site, one behind
another port of this machine, or one whose own name leads to
this machine must not get a single alert

The tests play the browser and the server in front of the
application. Like uvicorn, that server raises an OSError for
a browser that is gone, and refuses messages after the end of
a connection. Redis is fakeredis, except where it is missing:
either nothing listens at its address, or a small server
answers a subscription and is gone

Connects to:
  api/websocket      - /ws/alerts
  api/deps           - who may listen
  core/alerts        - ALERTS_CHANNEL
  core/log_config    - Throttle
  core/redis_manager - redis_manager
"""

import asyncio
import gc
import logging
import re
from collections.abc import Callable

import fakeredis.aioredis
import pytest
import redis.asyncio as aioredis

from app.api import deps as deps_module
from app.api import websocket as websocket_module
from app.config import settings
from app.core.alerts import ALERTS_CHANNEL
from app.core.log_config import Throttle
from app.core.redis_manager import redis_manager
from app.factory import create_app


TIMEOUT_SECONDS = 30
REDIS_UNAVAILABLE = 1011
POLICY_VIOLATION = 1008
SUBSCRIBED = (
    b"*3\r\n$9\r\nsubscribe\r\n$6\r\nalerts\r\n:1\r\n"
    b"*3\r\n$7\r\nmessage\r\n$6\r\nalerts\r\n$5\r\nfirst\r\n"
)

API_KEY = "a-real-secret"
HOST = "localhost:46969"
OWN_PAGE = {"host": HOST, "origin": f"http://{HOST}"}


class Dashboard:
    """
    A browser that has the dashboard open, or whoever sends these headers
    """
    def __init__(self, headers: dict[str, str] = OWN_PAGE) -> None:
        self._sent: asyncio.Queue[dict[str, object]] = asyncio.Queue()
        self._received: asyncio.Queue[dict[str, object]] = asyncio.Queue()
        self._has_left = False
        self._has_vanished = False
        self._sent.put_nowait({"type": "websocket.connect"})
        app = create_app()
        logging.getLogger("app").propagate = True
        scope = {
            "type": "websocket",
            "path": "/ws/alerts",
            "query_string": b"",
            "headers": [
                (name.encode(),
                 value.encode()) for name, value in headers.items()
            ],
        }
        self._connection = asyncio.create_task(
            app(scope,
                self._sent.get,
                self._deliver)
        )

    async def _deliver(self, message: dict[str, object]) -> None:
        """
        Take a message from the application, unless the browser is gone
        """
        if self._has_left:
            raise RuntimeError("message after the end of the connection")
        if self._has_vanished:
            raise OSError("connection lost")
        self._received.put_nowait(message)

    async def receive(self) -> dict[str, object]:
        """
        The next message from the application
        """
        async with asyncio.timeout(TIMEOUT_SECONDS):
            return await self._received.get()

    def leave(self) -> None:
        """
        Close the page. The server tells the application
        """
        self._has_left = True
        self._sent.put_nowait({"type": "websocket.disconnect", "code": 1000})

    def vanish(self) -> None:
        """
        Lose the network. The server notices when it sends something
        """
        self._has_vanished = True

    async def ended(self) -> None:
        """
        Wait for the application to be done with the connection, and have
        Python discard what is left of it. Only then does asyncio report a
        failed task that nobody asked for its result
        """
        async with asyncio.timeout(TIMEOUT_SECONDS):
            await self._connection
        gc.collect()


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch) -> fakeredis.aioredis.FakeRedis:
    """
    The Redis that alerts are published to
    """
    client = fakeredis.aioredis.FakeRedis(decode_responses = True)
    monkeypatch.setattr(redis_manager, "_client", client)
    return client


@pytest.fixture
def refusing_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A Redis that is not running
    """
    client = aioredis.from_url(settings.redis_url, decode_responses = True)
    monkeypatch.setattr(redis_manager, "_client", client)


@pytest.fixture
async def redis_goes_away(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """
    A Redis that answers a subscription with one alert, and is gone once the
    event is set
    """
    goes_away = asyncio.Event()

    async def subscribe_and_hang_up(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """
        Answer every command, and hang up after a subscription once the event is set
        """
        while request := await reader.read(4096):
            for command in re.findall(rb"\*\d+\r\n\$\d+\r\n(\w+)", request):
                writer.write(SUBSCRIBED if command == b"SUBSCRIBE" else b"+OK\r\n")
            if b"SUBSCRIBE" in request:
                await goes_away.wait()
                break
        writer.close()
        server.close()

    server = await asyncio.start_server(subscribe_and_hang_up, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = aioredis.from_url(f"redis://127.0.0.1:{port}", decode_responses = True)
    monkeypatch.setattr(redis_manager, "_client", client)
    return goes_away


def _errors(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """
    Every warning and error logged so far
    """
    return [record for record in caplog.records if record.levelno >= logging.WARNING]


async def test_alerts_arrive_after_a_quiet_time(
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A dashboard that is left open receives the next alert, whenever it comes
    """
    monkeypatch.setattr(websocket_module, "MESSAGE_WAIT_SECONDS", 0.01)
    dashboard = Dashboard()
    assert (await dashboard.receive())["type"] == "websocket.accept"

    await redis.publish(ALERTS_CHANNEL, "first")
    assert (await dashboard.receive())["text"] == "first"

    await asyncio.sleep(0.1)
    await redis.publish(ALERTS_CHANNEL, "second")
    assert (await dashboard.receive())["text"] == "second"

    dashboard.leave()
    await dashboard.ended()


async def test_closed_dashboard_leaves_nothing_behind(
    redis: fakeredis.aioredis.FakeRedis,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Closing the page is not an error, also when an alert comes right after it,
    and gives the Redis connection back
    """
    dashboard = Dashboard()
    await dashboard.receive()
    assert len(redis.connection_pool._in_use_connections) == 1

    dashboard.leave()
    await redis.publish(ALERTS_CHANNEL, "too late")
    await dashboard.ended()

    assert len(redis.connection_pool._in_use_connections) == 0
    assert asyncio.all_tasks() == {asyncio.current_task()}
    assert _errors(caplog) == []


async def test_vanished_dashboard_leaves_nothing_behind(
    redis: fakeredis.aioredis.FakeRedis,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A browser that lost its network does not say goodbye
    """
    dashboard = Dashboard()
    await dashboard.receive()
    dashboard.vanish()
    await redis.publish(ALERTS_CHANNEL, "an alert")
    await dashboard.ended()

    assert len(redis.connection_pool._in_use_connections) == 0
    assert asyncio.all_tasks() == {asyncio.current_task()}
    assert _errors(caplog) == []


@pytest.mark.parametrize("state", ["redis", "refusing_redis"])
async def test_dashboard_lost_while_connecting_is_up_to_the_server(
    state: str,
    request: pytest.FixtureRequest,
) -> None:
    """
    A server ends a connection that was never established by itself when it
    gets its own error back. uvicorn reports everything else, be it a group
    with the error in it or a normal return, as a failure of the application
    """
    request.getfixturevalue(state)
    dashboard = Dashboard()
    dashboard.vanish()

    with pytest.raises(OSError, match = "connection lost"):
        await dashboard.ended()


async def test_dashboard_is_told_when_redis_goes_away(
    redis_goes_away: asyncio.Event,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The dashboard loses its connection and shows that. The log names the
    reason in one line
    """
    dashboard = Dashboard()
    assert (await dashboard.receive())["type"] == "websocket.accept"
    assert (await dashboard.receive())["text"] == "first"

    redis_goes_away.set()
    closing = await dashboard.receive()
    await dashboard.ended()

    assert (closing["type"], closing["code"]) == ("websocket.close", REDIS_UNAVAILABLE)
    [error] = _errors(caplog)
    assert re.search(r"Redis .* 127\.0\.0\.1:\d+", error.getMessage())
    assert error.exc_info is None


@pytest.mark.parametrize("go", [Dashboard.leave, Dashboard.vanish])
async def test_dashboard_that_goes_together_with_redis_is_not_told(
    go: Callable[[Dashboard],
                 None],
    redis_goes_away: asyncio.Event,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The log names the failure of Redis, and not that nobody was left to hear
    of it
    """
    dashboard = Dashboard()
    await dashboard.receive()
    assert (await dashboard.receive())["text"] == "first"

    go(dashboard)
    redis_goes_away.set()
    await dashboard.ended()

    [error] = _errors(caplog)
    assert "Redis" in error.getMessage()


@pytest.mark.usefixtures("refusing_redis")
async def test_dashboard_is_turned_away_without_redis(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A connection that would never carry an alert is refused, so that the
    dashboard does not look connected
    """
    dashboard = Dashboard()
    answer = await dashboard.receive()
    await dashboard.ended()

    assert answer["type"] == "websocket.close"
    [error] = _errors(caplog)
    assert "Redis" in error.getMessage()
    assert error.exc_info is None


@pytest.fixture(params = [API_KEY, ""], ids = ["key", "no-key"])
def key_of_the_api(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> str:
    """
    An API that asks for a key, and one that nobody has given a key
    """
    monkeypatch.setattr(settings, "api_key", request.param)
    return request.param


async def _hears(client: Dashboard, redis: fakeredis.aioredis.FakeRedis) -> bool:
    """
    Whether alerts reach the client. One that is refused hears just that
    """
    answer = await client.receive()
    is_welcome = answer["type"] == "websocket.accept"
    if is_welcome:
        await redis.publish(ALERTS_CHANNEL, "an alert")
        assert (await client.receive())["text"] == "an alert"
        client.leave()
    else:
        assert (answer["type"], answer["code"]) == ("websocket.close", POLICY_VIOLATION)
    await client.ended()
    return is_welcome


def _at(address: str) -> Dashboard:
    """
    A page that connects to the address it came from
    """
    return Dashboard({"host": address.partition("://")[2], "origin": address})


@pytest.mark.usefixtures("key_of_the_api")
@pytest.mark.parametrize(
    "address",
    [
        "http://localhost:46969",
        "http://127.0.0.1:46969",
        "http://[::1]:46969",
        "http://10.0.0.5:46969",
        "http://localhost",
        "https://localhost:8443",
    ],
)
async def test_dashboard_may_listen_at_an_address_of_this_machine(
    address: str,
    redis: fakeredis.aioredis.FakeRedis,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The page and its socket have the same one, on whatever port, and a proxy in
    front of the dashboard can add HTTPS
    """
    assert await _hears(_at(address), redis)
    assert _errors(caplog) == []


@pytest.mark.usefixtures("key_of_the_api")
@pytest.mark.parametrize(
    "address",
    [
        "http://evil.example:46969",
        "http://localhost.evil.example:46969",
        "http://127.0.0.1.evil.example",
        "http://127x0y0z1:46969",
        "https://vigil.example.com",
    ],
)
async def test_page_may_not_listen_because_its_name_leads_here(
    address: str,
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Everybody can point a name of their own to 127.0.0.1. Their page and the
    socket have the same address then, like those of the dashboard. A name
    that is meant for the dashboard has to be configured
    """
    assert not await _hears(_at(address), redis)

    monkeypatch.setattr(settings, "allowed_origins", address)
    assert await _hears(_at(address), redis)


@pytest.mark.usefixtures("key_of_the_api")
@pytest.mark.parametrize(
    "page",
    [
        "https://evil.example",
        "http://localhost:3000",
        "http://localhost",
        "http://127.0.0.1:46969",
        "http://localhost:46969.evil.example",
        "http://evil.example:46969",
        "null",
        "",
    ],
)
async def test_page_of_another_site_may_not_listen(
    page: str,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    It can connect through the browser of somebody who has the dashboard, and
    must not learn who attacks the site, and how
    """
    assert not await _hears(Dashboard({"host": HOST, "origin": page}), redis)


@pytest.mark.usefixtures("key_of_the_api")
@pytest.mark.parametrize(
    "allowed_origins",
    [
        "https://soc.example.com",
        "https://vigil.example.com, https://soc.example.com",
        "https://soc.example.com/",
        "https://SOC.Example.com",
    ],
    ids = ["one",
           "two",
           "copied",
           "capitals"],
)
async def test_dashboard_behind_a_proxy_may_listen_once_it_is_configured(
    allowed_origins: str,
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A proxy that does not pass the Host header on hides the address of the
    page. ALLOWED_ORIGINS can name more than one, and an address that was
    copied from a browser ends with a slash
    """
    headers = {"host": "vigil-frontend", "origin": "https://soc.example.com"}
    assert not await _hears(Dashboard(headers), redis)

    monkeypatch.setattr(settings, "allowed_origins", allowed_origins)
    assert await _hears(Dashboard(headers), redis)
    assert await _hears(Dashboard(OWN_PAGE), redis)
    for page in ("https://soc.example.com.evil.example", "https://soc.example", ","):
        assert not await _hears(Dashboard({**headers, "origin": page}), redis)


async def test_program_needs_the_api_key(
    key_of_the_api: str,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    Only browsers say which page they come from. Anybody else is asked for the
    key, like everywhere in the API
    """
    needs_none = not key_of_the_api

    assert await _hears(Dashboard({"host": HOST, "x-api-key": API_KEY}), redis)
    assert await _hears(Dashboard({"host": HOST}), redis) is needs_none
    assert await _hears(
        Dashboard({
            "host": HOST,
            "x-api-key": "a-wrong-secret"
        }),
        redis
    ) is needs_none


async def test_log_says_once_which_page_was_refused(
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    It names the variable that lets the dashboard in, if it was the dashboard.
    A page can try as often as it wants, and does not fill the log with that
    """
    monkeypatch.setattr(deps_module, "_throttle", Throttle())
    for _ in range(3):
        await _hears(Dashboard({"host": HOST, "origin": "https://evil.example"}), redis)

    [refusal] = _errors(caplog)
    assert "https://evil.example" in refusal.getMessage()
    assert "ALLOWED_ORIGINS" in refusal.getMessage()
