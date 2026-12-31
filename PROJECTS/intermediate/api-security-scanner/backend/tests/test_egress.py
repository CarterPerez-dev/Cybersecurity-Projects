"""
©AngelaMos | 2026
test_egress.py

Tests that scans only connect to public addresses

FakeDNS answers for the names that end in .test. InternalService is a real
port on 127.0.0.1 and tells whether somebody connected to it. A small HTTPS
server shows that a certificate is still checked against the name.

Tests:
  PublicHTTPConnection - internal addresses, redirects, names that change
  find_public_addresses() - one message for internal and for missing names
  PublicHTTPSConnection - the certificate has to match the name

Connects to:
  egress.py - the connections under test
  auth_scanner.py - sends the requests, as any scanner would
  fake_target.py, conftest.py - clock, client, and account
"""

import socket
import ssl
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any
from urllib.parse import urlsplit

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from fastapi.testclient import TestClient
from requests.adapters import HTTPAdapter

from config import settings
from scanners import AuthScanner, egress
from scanners.egress import PrivateTargetError
from tests.fake_target import Clock, FakeTarget


PUBLIC = "93.184.216.34"
OTHER_PUBLIC = "2606:2800:220:1:248:1893:25c8:1946"
INTERNAL = [
    "127.0.0.1",
    "0.0.0.0",
    "10.0.0.5",
    "172.20.0.2",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "::1",
    "fd00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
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
    dns["mixed.test"] = [["10.0.0.5", PUBLIC, OTHER_PUBLIC]]

    with pytest.raises(requests.ConnectionError):
        request("http://mixed.test/")

    assert contacted == [PUBLIC, OTHER_PUBLIC]


def test_silent_addresses_share_the_timeout_of_one_connection(
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
    dns: Names,
) -> None:
    def time_out(connection: socket.socket, _: Any) -> None:
        clock.sleep(connection.gettimeout() or 0)
        raise TimeoutError("timed out")

    monkeypatch.setattr(egress, "time", clock)
    monkeypatch.setattr(socket.socket, "connect", time_out)
    dns["silent.test"] = [[f"93.184.216.{number}" for number in range(1, 51)]]
    started = clock.now

    with pytest.raises(requests.ConnectTimeout):
        request("http://silent.test/")

    assert clock.now - started <= 0.5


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
    Answers with the Host header it received
    """
    def do_GET(self) -> None:
        """
        Handle a GET request
        """
        body = self.headers["Host"].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: Any) -> None:
        """
        Keep the test output clean
        """


@pytest.fixture
def certificate(tmp_path: Path) -> Path:
    """
    Key and self-signed certificate of api.test
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "api.test")])
    names = x509.SubjectAlternativeName([x509.DNSName("api.test")])
    now = datetime.now(UTC)

    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name)
    builder = builder.public_key(key.public_key()).serial_number(1)
    builder = builder.not_valid_before(now - timedelta(days = 1))
    builder = builder.not_valid_after(now + timedelta(days = 1))
    builder = builder.add_extension(names, critical = False)

    file = tmp_path / "api.pem"
    file.write_bytes(
        key.private_bytes(Encoding.PEM,
                          PrivateFormat.PKCS8,
                          NoEncryption())
    )
    with file.open("ab") as pem:
        pem.write(builder.sign(key, hashes.SHA256()).public_bytes(Encoding.PEM))

    return file


@pytest.fixture
def tls_port(certificate: Path) -> Iterator[int]:
    """
    Port of an HTTPS server with the certificate of api.test
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)

    with HTTPServer(("127.0.0.1", 0), EchoHost) as server:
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
