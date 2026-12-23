"""
ⒸAngelaMos | 2026
conftest.py

Shared fixtures that keep the test suite off the internet

The network fixture is applied to every test. A query to an address that no
test has scripted times out and a WHOIS lookup without a canned reply fails,
so the results are the same with or without an internet connection.

Rich ignores the width of a dumb terminal unless its height is set as well.

Fixtures:
  network - FakeNetwork that carries every DNS query of the test
  whois_replies - Raw WHOIS text by domain, parsed by the real python-whois
  run - Runs one CLI command and returns its exit code, stdout and stderr

Connects to:
  fake_network.py - imports FakeNetwork
  cli.py - imports app (the Typer application under test)
  output.py - imports both consoles to fix the terminal width
"""

from collections.abc import Callable
from io import StringIO
from typing import Any

import dns.asyncquery
import dns.query
import dns.resolver
import pytest
import whois
from typer.testing import CliRunner, Result

from dnslookup.cli import app
from dnslookup.output import console, error_console
from tests.fake_network import FakeNetwork


TERMINAL_HEIGHT = 25


@pytest.fixture(autouse = True)
def network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    """
    Carry every DNS query of the test to scripted servers
    """
    fake = FakeNetwork()
    read_resolv_conf = dns.resolver.BaseResolver.read_resolv_conf

    def read_fake_resolv_conf(resolver: dns.resolver.BaseResolver, _: Any) -> None:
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
def whois_replies(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """
    Serve raw WHOIS text by domain in place of the WHOIS socket
    """
    texts: dict[str, str] = {}

    def whois_lookup(
        _: whois.NICClient,
        options: Any,
        domain: str,
        *args: Any,
        **kwargs: Any
    ) -> str:
        return texts[domain]

    monkeypatch.setattr(whois.NICClient, "whois_lookup", whois_lookup)
    return texts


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
        monkeypatch.setattr(console, "size", (width, TERMINAL_HEIGHT))
        monkeypatch.setattr(error_console, "size", (width, TERMINAL_HEIGHT))
        monkeypatch.setenv("COLUMNS", str(width))
        return CliRunner().invoke(app, list(args), env = env)

    return invoke
