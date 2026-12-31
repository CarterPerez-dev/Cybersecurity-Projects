"""
ⒸAngelaMos | 2026
conftest.py

Shared fixtures that keep the test suite off the internet

The network, web, and whois_replies fixtures are applied to every test. A query
to an address that no test has scripted times out, and a web request to a page
or a WHOIS query for a name that no test has scripted is refused, so the results
are the same with or without an internet connection.

IANA's list names no RDAP server unless a test puts one there, so a lookup goes
straight to WHOIS by default. Each test has a cache folder of its own.

Rich ignores the width of a dumb terminal unless its height is set as well.

Fixtures:
  network - FakeNetwork that carries every DNS query of the test
  web - FakeWeb that carries every web request of the test
  cache_folder - Folder that the system names as the one for caches, which does not exist yet
  whois_replies - Raw WHOIS text by domain, or by ending or server where a test needs it
  endless - Reply that keeps a client waiting until the test is over
  run - Runs one CLI command and returns its exit code, stdout and stderr

Connects to:
  fake_network.py - imports FakeNetwork, FakeWeb, WebSocket, page(), and WhoisSocket
  cli.py - imports app (the Typer application under test)
  output.py - imports both consoles to fix the terminal width
  rdap_lookup.py - imports the address of IANA's list
"""

import http.client
from collections.abc import Callable, Iterator
from io import StringIO
from pathlib import Path
from threading import Event
from typing import Any

import dns.asyncquery
import dns.query
import dns.resolver
import pytest
import whois
from typer.testing import CliRunner, Result

from dnslookup.cli import app
from dnslookup.output import console, error_console
from dnslookup.rdap_lookup import SERVER_LIST_URL
from tests.fake_network import (
    FakeNetwork,
    FakeWeb,
    Replies,
    WebSocket,
    WhoisSocket,
    page,
)


TERMINAL_HEIGHT = 25


@pytest.fixture(autouse = True)
def network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    """
    Carry every DNS query of the test to scripted servers
    """
    fake = FakeNetwork()
    read_resolv_conf = dns.resolver.BaseResolver.read_resolv_conf

    def read_fake_resolv_conf(resolver: dns.resolver.BaseResolver, _: Any) -> None:
        """
        Configure a resolver from the text of the fake network and not from a file
        """
        read_resolv_conf(resolver, StringIO(fake.resolv_conf))

    monkeypatch.setattr(dns.query, "udp", fake.udp)
    monkeypatch.setattr(dns.query, "tcp", fake.tcp)
    monkeypatch.setattr(dns.asyncquery, "udp", fake.async_udp)
    monkeypatch.setattr(dns.asyncquery, "tcp", fake.async_tcp)
    monkeypatch.setattr(dns.resolver, "default_resolver", None)
    monkeypatch.setattr(
        dns.resolver.BaseResolver,
        "read_resolv_conf",
        read_fake_resolv_conf
    )
    return fake


@pytest.fixture(autouse = True)
def web(monkeypatch: pytest.MonkeyPatch) -> FakeWeb:
    """
    Carry every web request of the test to scripted pages, even past a proxy
    """
    fake = FakeWeb()
    fake.pages[SERVER_LIST_URL] = page({"services": []})

    def connect(connection: http.client.HTTPConnection) -> None:
        """
        Record a connection and connect it to the fake web
        """
        fake.connections.append(connection)
        is_secure = isinstance(connection, http.client.HTTPSConnection)
        scheme = "https" if is_secure else "http"
        connection.sock = WebSocket(fake, f"{scheme}://{connection.host}")

    monkeypatch.setattr(http.client.HTTPConnection, "connect", connect)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
    monkeypatch.setenv("no_proxy", "*")
    return fake


@pytest.fixture(autouse = True)
def cache_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """
    Name a folder that does not exist yet as the one for caches, on Linux, macOS, and Windows
    """
    folder = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(folder))
    monkeypatch.setenv("LOCALAPPDATA", str(folder))
    return folder


@pytest.fixture(autouse = True)
def whois_replies(monkeypatch: pytest.MonkeyPatch) -> Replies:
    """
    Carry every WHOIS query of the test to scripted replies
    """
    scripted: Replies = {}

    def get_socket(_: whois.NICClient) -> WhoisSocket:
        """
        Give python-whois a socket that answers from the scripted replies
        """
        return WhoisSocket(scripted)

    monkeypatch.setattr(whois.NICClient, "get_socket", get_socket)
    return scripted


@pytest.fixture
def endless() -> Iterator[Event]:
    """
    Script a server that never finishes, and let its client go when the test is over
    """
    event = Event()
    yield event
    event.set()


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Result]:
    """
    Run one CLI command on a terminal of the given width
    """
    def invoke(
        *args: str,
        width: int = 80,
        env: dict[str,
                  str] | None = None
    ) -> Result:
        """
        Set the size of both consoles, then run the command
        """
        monkeypatch.setattr(console, "size", (width, TERMINAL_HEIGHT))
        monkeypatch.setattr(error_console, "size", (width, TERMINAL_HEIGHT))
        monkeypatch.setenv("COLUMNS", str(width))
        return CliRunner().invoke(app, list(args), env = env)

    return invoke
