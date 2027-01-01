"""
©AngelaMos | 2026
test_time_limit.py

Tests that no target holds a test past its time limit

The targets are real servers on 127.0.0.1 that send one piece every 50
milliseconds and never come to an end. They give up after five seconds, so a
limit that does not hold is a failed test and not an endless one.

Tests:
  one request - ends in time wherever the answer trickles, also over TLS
  a name server without an answer, and a proxy from the environment
  a whole scan - takes no longer than the limits of its four tests together

Connects to:
  egress.py - gives every wait the time that is left
  base_scanner.py, auth_scanner.py - the limit, and a scanner to send requests
  conftest.py - client, account, and the certificate
"""

import socket
import ssl
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from functools import partial
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from threading import Event, Thread
from typing import Any

import pytest
import requests
from fastapi.testclient import TestClient

from config import settings
from core.enums import TestType as ScanTest
from scanners import AuthScanner, ScanInconclusiveError, egress
from scanners.egress import PrivateTargetError
from tests.fake_target import Clock


LIMIT_SECONDS = 0.5
TOLERANCE_SECONDS = 2
SERVER_GIVES_UP_AFTER = 5
SECONDS_BETWEEN_PIECES = 0.05

OK = b"HTTP/1.1 200 OK\r\n"
MUCH = b"Content-Length: 1000000\r\n\r\n"
CHUNKED = b"Transfer-Encoding: chunked\r\n\r\n"
GZIP_WITH_A_NAME = b"\x1f\x8b\x08\x08" + bytes(6)

ENDLESS = {
    "status line": (b"HTTP/1.1 200 ",
                    b"x"),
    "interim answers": (b"",
                        b"HTTP/1.1 100 Continue\r\n\r\n"),
    "header": (OK + b"X: ",
               b"x"),
    "body": (OK + MUCH,
             b"x"),
    "body of a redirect": (
        b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\n" + MUCH,
        b"x",
    ),
    "compressed body that never gets to its content": (
        OK + b"Content-Encoding: gzip\r\n" + MUCH + GZIP_WITH_A_NAME,
        b"x",
    ),
    "chunk size": (OK + CHUNKED + b"1;",
                   b"x"),
    "trailers": (OK + CHUNKED + b"0\r\n",
                 b"X: x\r\n"),
}

pytestmark = pytest.mark.filterwarnings("ignore:Unverified HTTPS request")


@contextmanager
def trickle(
    start: bytes,
    piece: bytes,
    silent_after: float = SERVER_GIVES_UP_AFTER,
    certificate: Path | None = None,
) -> Iterator[str]:
    """
    Address of a server that never comes to the end of its answer
    """
    class Trickle(BaseRequestHandler):
        """
        One guest of the server
        """
        def handle(self) -> None:
            """
            Begin an answer, and go on with it piece by piece
            """
            with suppress(OSError):
                self.request.recv(65_536)
                self.request.sendall(start)
                began = time.monotonic()
                while (waited := time.monotonic() - began) < SERVER_GIVES_UP_AFTER:
                    if waited < silent_after:
                        self.request.sendall(piece)
                    time.sleep(SECONDS_BETWEEN_PIECES)

    with ThreadingTCPServer(("127.0.0.1", 0), Trickle) as server:
        server.daemon_threads = True
        scheme = "http"
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate)
            server.socket = context.wrap_socket(server.socket, server_side = True)
            scheme = "https"
        serve = partial(server.serve_forever, SECONDS_BETWEEN_PIECES)
        Thread(target = serve, daemon = True).start()
        yield f"{scheme}://127.0.0.1:{server.server_address[1]}/"
        server.shutdown()


@pytest.fixture(autouse = True)
def little_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A limit that a test can wait for, and targets on this machine
    """
    monkeypatch.setattr(settings, "SCANNER_MAX_SECONDS_PER_TEST", LIMIT_SECONDS)
    monkeypatch.setattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", True)


def measure(
    send: Callable[[],
                   Any],
    error: type[Exception] = ScanInconclusiveError,
) -> float:
    """
    Seconds until a request is given up
    """
    began = time.monotonic()
    with pytest.raises(error):
        send()
    return time.monotonic() - began


def request(target_url: str) -> Callable[[], Any]:
    """
    Prepare a single request, sent the way every scanner does
    """
    scanner = AuthScanner(target_url)
    scanner.session.verify = False
    return lambda: scanner.send_once("GET", "/")


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize(("start", "piece"), ENDLESS.values(), ids = ENDLESS.keys())
def test_no_part_of_an_answer_outlasts_the_time_limit(
    certificate: Path,
    scheme: str,
    start: bytes,
    piece: bytes,
) -> None:
    with trickle(
            start,
            piece,
            certificate = certificate if scheme == "https" else None,
    ) as target_url:
        assert measure(request(target_url)) < LIMIT_SECONDS + TOLERANCE_SECONDS


@pytest.mark.parametrize(
    ("internal_targets",
     "error"),
    [(True,
      ScanInconclusiveError),
     (False,
      PrivateTargetError)],
)
def test_silent_name_server_does_not_outlast_the_time_limit(
    monkeypatch: pytest.MonkeyPatch,
    internal_targets: bool,
    error: type[Exception],
) -> None:
    given_up = Event()

    def say_nothing(*_question: Any, **_hints: Any) -> list[Any]:
        given_up.wait(SERVER_GIVES_UP_AFTER)
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure")

    monkeypatch.setattr(socket, "getaddrinfo", say_nothing)
    monkeypatch.setattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", internal_targets)

    waited = measure(request("http://target.test/"), error)
    given_up.set()

    assert waited < LIMIT_SECONDS + TOLERANCE_SECONDS


def test_handshake_gets_what_the_connection_has_left_of_the_time(
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
) -> None:
    timeouts = []

    def connect_slowly(_: socket.socket, _address: tuple[Any, ...]) -> None:
        clock.sleep(LIMIT_SECONDS * 0.75)

    def shake_hands(_: ssl.SSLContext, connected: socket.socket, **_names: Any) -> None:
        timeouts.append(connected.gettimeout())
        raise TimeoutError("timed out")

    monkeypatch.setattr(egress, "time", clock)
    monkeypatch.setattr(socket.socket, "connect", connect_slowly)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", shake_hands)

    with pytest.raises(requests.ReadTimeout):
        request("https://127.0.0.1/")()

    assert timeouts == [pytest.approx(LIMIT_SECONDS * 0.25)]


def test_proxy_of_the_environment_does_not_outlast_the_time_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with trickle(*ENDLESS["header"]) as proxy:
        monkeypatch.setenv("HTTP_PROXY", proxy)
        monkeypatch.delenv("NO_PROXY", raising = False)
        monkeypatch.delenv("no_proxy", raising = False)

        waited = measure(request("http://target.test/"))

    assert waited < LIMIT_SECONDS + TOLERANCE_SECONDS


def test_scan_takes_no_longer_than_the_limits_of_its_tests(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    account: dict[str,
                  str],
) -> None:
    monkeypatch.setattr(settings, "SCANNER_MAX_SECONDS_PER_TEST", 1)

    with trickle(*ENDLESS["body"], silent_after = 0.85) as target_url:
        began = time.monotonic()
        scan = client.post(
            "/scans/",
            headers = account,
            json = {
                "target_url": target_url,
                "tests_to_run": list(ScanTest)
            },
        ).json()
        took = time.monotonic() - began

    assert [result["status"] for result in scan["test_results"]] == ["error"] * 4
    assert took < len(ScanTest) + TOLERANCE_SECONDS
