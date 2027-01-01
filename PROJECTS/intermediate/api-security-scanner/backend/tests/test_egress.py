"""
©AngelaMos | 2026
test_egress.py

Tests that scans only connect to public addresses

FakeDNS answers for the names that end in .test. InternalService is a real
port on 127.0.0.1 and tells whether somebody connected to it. A small HTTPS
server shows that a certificate is still checked against the name.

Tests:
  TargetConnection - internal addresses, redirects, names that change, and
    the time for each address of a name
  find_public_addresses() - one message for internal and for missing names
  SecureTargetConnection - the certificate has to match the name, and several
    requests share a connection
  TargetResponse - all headers of an answer together have a limit

Connects to:
  egress.py - the connections under test
  auth_scanner.py - sends the requests, as any scanner would
  fake_target.py, conftest.py - clock, client, and account
"""

import socket
import ssl
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any
from urllib.parse import urlsplit

import pytest
import requests
from fastapi.testclient import TestClient
from requests.adapters import HTTPAdapter

from config import settings
from scanners import AuthScanner, egress
from scanners.egress import PrivateTargetError
from tests.fake_target import Clock, FakeTarget


PUBLIC = "93.184.216.34"
OTHER_PUBLIC = "2606:2800:220:1:248:1893:25c8:1946"
PUBLIC_BEHIND_NAT64 = "64:ff9b::5db8:d822"
INTERNAL = [
    "127.0.0.1",
    "0.0.0.0",
    "10.0.0.5",
    "172.20.0.2",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "224.0.0.1",
    "::1",
    "fd00::1",
    "fe80::1",
    "fec0::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::10.0.0.5",
    "::ffff:0:10.0.0.5",
    "64:ff9b::10.0.0.5",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::10.0.0.5",
]

Names = dict[str, list[list[str]]]

pytestmark = pytest.mark.usefixtures("clock")


class FakeDNS:
    """
    Resolver that knows the names a test sets and no others

    A name has one list of addresses for each lookup, the last one stays
    """
    def __init__(self) -> None:
        self.names: Names = {}
        self.resolve = socket.getaddrinfo

    def getaddrinfo(self, host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        """
        Answer a lookup in place of socket.getaddrinfo
        """
        addresses = [host]

        if host.endswith(".test"):
            if host not in self.names:
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
            lookups = self.names[host]
            addresses = lookups.pop(0) if len(lookups) > 1 else lookups[0]

        return [
            answer for address in addresses
            for answer in self.resolve(address, port, *args, **kwargs)
        ]


@pytest.fixture(autouse = True)
def only_public_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Settings of a stack that other people can use
    """
    monkeypatch.setattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", False)


@pytest.fixture
def dns(monkeypatch: pytest.MonkeyPatch) -> Names:
    """
    Names of the fake resolver
    """
    fake = FakeDNS()
    monkeypatch.setattr(socket, "getaddrinfo", fake.getaddrinfo)
    return fake.names


@pytest.fixture
def contacted(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """
    Addresses a socket tried to connect to, all of them refuse
    """
    addresses = []

    def connect(_: socket.socket, address: tuple[Any, ...]) -> None:
        addresses.append(address[0])
        raise ConnectionRefusedError("Connection refused")

    monkeypatch.setattr(socket.socket, "connect", connect)
    return addresses


class InternalService:
    """
    Port on this machine that tells if somebody connected
    """
    def __init__(self, listener: socket.socket) -> None:
        self.listener = listener
        self.address = f"127.0.0.1:{listener.getsockname()[1]}"

    @property
    def was_contacted(self) -> bool:
        """
        Look for a connection that waits to be accepted
        """
        try:
            self.listener.accept()[0].close()
        except TimeoutError:
            return False
        return True


@pytest.fixture
def service() -> Iterator[InternalService]:
    """
    Internal service that never answers
    """
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(0.1)
        yield InternalService(listener)


def request(url: str) -> requests.Response:
    """
    Send a single request the way every scanner does
    """
    return AuthScanner(url).send_once("GET", "/", timeout = 0.5)


@pytest.mark.parametrize("address", INTERNAL)
def test_name_of_an_internal_address_is_refused(
    dns: Names,
    contacted: list[str],
    address: str,
) -> None:
    dns["internal.test"] = [[address]]

    with pytest.raises(PrivateTargetError):
        request("http://internal.test/")

    assert not contacted


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "2130706433", "[::1]"])
def test_every_spelling_of_this_machine_is_refused(
    contacted: list[str],
    host: str,
) -> None:
    with pytest.raises(PrivateTargetError):
        request(f"http://{host}/")

    assert not contacted


def test_redirect_to_an_internal_address_is_refused(
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
    service: InternalService,
) -> None:
    location = {"Location": f"http://{service.address}/"}
    front = FakeTarget(clock, lambda _: (302, location, ""))
    send = HTTPAdapter.send

    def send_past_the_front(
        adapter: HTTPAdapter,
        prepared: requests.PreparedRequest,
        **kwargs: Any,
    ) -> requests.Response:
        answers = front.send if prepared.url == "http://front.test/" else send
        return answers(adapter, prepared, **kwargs)

    monkeypatch.setattr(HTTPAdapter, "send", send_past_the_front)

    with pytest.raises(PrivateTargetError):
        request("http://front.test/")

    assert not service.was_contacted


def test_address_that_was_checked_is_the_one_that_is_used(
    dns: Names,
    contacted: list[str],
) -> None:
    dns["changing.test"] = [[PUBLIC], ["127.0.0.1"]]

    with pytest.raises(requests.ConnectionError):
        request("http://changing.test/")

    assert contacted == [PUBLIC]


def test_all_public_addresses_of_a_name_are_tried(
    dns: Names,
    contacted: list[str],
) -> None:
    dns["mixed.test"] = [["10.0.0.5", PUBLIC, OTHER_PUBLIC, PUBLIC_BEHIND_NAT64]]

    with pytest.raises(requests.ConnectionError):
        request("http://mixed.test/")

    assert contacted == [PUBLIC, OTHER_PUBLIC, PUBLIC_BEHIND_NAT64]


@pytest.mark.parametrize(
    ("addresses",
     "delay",
     "waits"),
    [
        (5,
         0,
         [0.1] * 5),
        (5,
         0.5,
         [0.1]),
        (1000,
         0,
         [0.05] * 10),
    ],
    ids = ["few",
           "few and late",
           "far too many"],
)
def test_silent_addresses_share_the_timeout_of_one_connection(
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
    dns: Names,
    addresses: int,
    delay: float,
    waits: list[float],
) -> None:
    waited = []

    def time_out(connection: socket.socket, _: Any) -> None:
        waited.append(connection.gettimeout())
        clock.sleep(waited[-1] + delay)
        raise TimeoutError("timed out")

    monkeypatch.setattr(egress, "time", clock)
    monkeypatch.setattr(socket.socket, "connect", time_out)
    dns["silent.test"] = [[f"93.184.{n // 250}.{n % 250}" for n in range(addresses)]]

    with pytest.raises(requests.ConnectTimeout):
        request("http://silent.test/")

    assert waited == pytest.approx(waits)


@pytest.mark.parametrize("internal_targets", [True, False])
def test_silent_address_leaves_time_for_the_next_one(
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
    dns: Names,
    internal_targets: bool,
) -> None:
    waits = {}

    def connect(connection: socket.socket, address: tuple[Any, ...]) -> None:
        waits[address[0]] = connection.gettimeout()
        if address[0] == PUBLIC:
            clock.sleep(waits[PUBLIC])
            raise TimeoutError("timed out")

    def shake_hands(_: ssl.SSLContext, connected: socket.socket, **_names: Any) -> None:
        waits["handshake"] = connected.gettimeout()
        raise TimeoutError("timed out")

    monkeypatch.setattr(egress, "time", clock)
    monkeypatch.setattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", internal_targets)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", shake_hands)
    dns["dual.test"] = [[PUBLIC, OTHER_PUBLIC]]

    with pytest.raises(requests.ReadTimeout):
        request("https://dual.test/")

    assert waits == {PUBLIC: 0.25, OTHER_PUBLIC: 0.25, "handshake": 0.5}


def test_proxy_of_the_environment_gets_no_request(
    monkeypatch: pytest.MonkeyPatch,
    dns: Names,
    service: InternalService,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", f"http://{service.address}")
    dns["internal.test"] = [["10.0.0.5"]]

    with pytest.raises(PrivateTargetError):
        request("http://internal.test/")

    assert not service.was_contacted


def test_internal_addresses_can_be_allowed(
    monkeypatch: pytest.MonkeyPatch,
    service: InternalService,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", True)

    with pytest.raises(requests.ReadTimeout):
        request(f"http://{service.address}/")

    assert service.was_contacted


def test_all_internal_targets_get_the_same_result(
    client: TestClient,
    account: dict[str,
                  str],
    dns: Names,
    service: InternalService,
) -> None:
    dns["db.test"] = [["172.20.0.2"]]
    results = set()

    for target in [
            f"http://{service.address}/",
            "http://127.0.0.1:1/",
            "http://db.test:5432/",
            "http://no-such-name.test/",
    ]:
        response = client.post(
            "/scans/",
            headers = account,
            json = {
                "target_url": target,
                "tests_to_run": ["auth"]
            },
        )
        result = response.json()["test_results"][0]
        assert result["status"] == "error"
        assert result["evidence_json"]["error"] in result["details"]
        results.add(result["details"].replace(str(urlsplit(target).hostname), "HOST"))

    assert len(results) == 1
    assert not service.was_contacted


class EchoHost(BaseHTTPRequestHandler):
    """
    Answers with the Host header it received, and the port of its client

    A number at the end of the path asks for that many kilobytes of headers
    """

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        """
        Handle a GET request
        """
        body = self.headers["Host"].encode()
        self.send_response(200)
        self.send_header("X-Client-Port", str(self.client_address[1]))
        self.send_header("Content-Length", str(len(body)))
        for _ in range(int(self.path.strip("/") or 0)):
            self.send_header("X-Padding", "x" * 1024)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: Any) -> None:
        """
        Keep the test output clean
        """


@pytest.fixture
def tls_port(certificate: Path) -> Iterator[int]:
    """
    Port of an HTTPS server with the certificate of api.test
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)

    with ThreadingHTTPServer(("127.0.0.1", 0), EchoHost) as server:
        server.daemon_threads = True
        server.socket = context.wrap_socket(server.socket, server_side = True)
        Thread(target = server.serve_forever, daemon = True).start()
        yield server.server_port
        server.shutdown()


@pytest.mark.parametrize("name", ["api.test", "other.test"])
def test_server_still_has_to_prove_its_name(
    monkeypatch: pytest.MonkeyPatch,
    dns: Names,
    certificate: Path,
    tls_port: int,
    name: str,
) -> None:
    monkeypatch.setattr(egress, "is_public", lambda _: True)
    dns[name] = [["127.0.0.1"]]
    scanner = AuthScanner(f"https://{name}:{tls_port}/")
    scanner.session.verify = str(certificate)

    if name == "other.test":
        with pytest.raises(requests.exceptions.SSLError):
            scanner.send_once("GET", "/")
    else:
        assert scanner.send_once("GET", "/").text == f"{name}:{tls_port}"


def test_requests_to_one_server_share_a_connection(
    monkeypatch: pytest.MonkeyPatch,
    certificate: Path,
    dns: Names,
    tls_port: int,
) -> None:
    monkeypatch.setattr(egress, "is_public", lambda _: True)
    dns["api.test"] = [["127.0.0.1"]]
    scanner = AuthScanner(f"https://api.test:{tls_port}/")
    scanner.session.verify = str(certificate)

    answers = [scanner.send_once("GET", "/") for _ in range(3)]

    assert len({response.headers["X-Client-Port"] for response in answers}) == 1


def test_headers_of_one_answer_have_a_limit_together(
    monkeypatch: pytest.MonkeyPatch,
    certificate: Path,
    dns: Names,
    tls_port: int,
) -> None:
    monkeypatch.setattr(egress, "is_public", lambda _: True)
    dns["api.test"] = [["127.0.0.1"]]
    scanner = AuthScanner(f"https://api.test:{tls_port}/")
    scanner.session.verify = str(certificate)

    assert scanner.send_once("GET", "/60").status_code == 200
    with pytest.raises(requests.ConnectionError, match = "bytes of headers"):
        scanner.send_once("GET", "/64")
