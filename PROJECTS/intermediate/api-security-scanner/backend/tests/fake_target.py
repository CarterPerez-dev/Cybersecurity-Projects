"""
©AngelaMos | 2026
fake_target.py

Stand-ins for the network and the time module

FakeTarget answers in place of HTTPAdapter.send. Everything above that is
real: sessions, redirects, and the limits of LimitedAdapter. A test sets
handler to decide the answers and reads in sent what arrived. A request takes
0.05 seconds on the Clock, and a sleep only moves it forward.

Key exports:
  FakeTarget, SentRequest - the target, and what it received
  Clock - used by base_scanner.py in place of the time module
  answer(), fail() - handlers that treat every request alike

Connects to:
  conftest.py - the fixtures target and clock put both in place
  test_*_scanner.py, test_scan_api.py - decide what the target answers
"""

import io
from collections.abc import Callable
from dataclasses import dataclass, field
from http.client import HTTPMessage
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter


LATENCY_SECONDS = 0.05
JSON_HEADERS = {"Content-Type": "application/json"}


class Clock:
    """
    Takes the place of the time module, sleeping only moves it forward
    """
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def monotonic(self) -> float:
        """
        Return the current reading
        """
        return self.now

    def sleep(self, seconds: float) -> None:
        """
        Move the clock forward
        """
        self.now += seconds


@dataclass(frozen = True)
class SentRequest:
    """
    One request as it left the requests library
    """

    url: str
    headers: dict[str, str]
    timeout: float

    @property
    def path(self) -> str:
        """
        Path of the request
        """
        return urlsplit(self.url).path

    @property
    def params(self) -> dict[str, str]:
        """
        Decoded query parameters of the request
        """
        return dict(parse_qsl(urlsplit(self.url).query, keep_blank_values = True))


Answer = tuple[int, dict[str, str], str]
Handler = Callable[[SentRequest], Answer]


def answer(status: int, body: str = "{}", **headers: str) -> Handler:
    """
    Build a handler that gives every request the same answer
    """
    return lambda _: (status, JSON_HEADERS | headers, body)


def fail(error: Exception) -> Handler:
    """
    Build a handler that fails every request
    """
    def handler(_: SentRequest) -> Answer:
        raise error

    return handler


@dataclass
class FakeTarget:
    """
    Takes the place of the network below requests.Session
    """

    clock: Clock
    handler: Handler = field(default_factory = lambda: answer(200))
    sent: list[SentRequest] = field(default_factory = list)

    def send(
        self,
        adapter: HTTPAdapter,
        request: requests.PreparedRequest,
        **kwargs: Any,
    ) -> requests.Response:
        """
        Answer a request in place of HTTPAdapter.send
        """
        sent = SentRequest(
            url = str(request.url),
            headers = dict(request.headers),
            timeout = kwargs["timeout"],
        )
        self.sent.append(sent)
        self.clock.sleep(LATENCY_SECONDS)

        status, headers, body = self.handler(sent)
        message = HTTPMessage()
        for name, value in headers.items():
            message[name] = value

        raw = urllib3.HTTPResponse(
            body = io.BytesIO(body.encode()),
            headers = headers,
            status = status,
            preload_content = False,
            original_response = SimpleNamespace(
                msg = message,
                isclosed = lambda: True,
            ),
        )
        return adapter.build_response(request, raw)

    def hang(self, request: SentRequest) -> Answer:
        """
        Accept a request and never answer it
        """
        self.clock.sleep(max(0, request.timeout - LATENCY_SECONDS))
        raise requests.ReadTimeout("Read timed out.")
