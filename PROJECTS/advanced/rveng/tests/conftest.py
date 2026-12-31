"""
©AngelaMos | 2026
conftest.py

Fixtures that several test files share

gate, gate_stripped, and gate_hardened are three builds of gate.c, and the tests
know the addresses in them. Building them again, even with just another version
of gcc, can move everything. app_port is a web server that stands in for the
running app and has nothing but an empty list of challenges.

Key exports:
  gate_bytes, gate_stripped_bytes, gate_hardened_bytes - the three builds
  app_port - the port of the stand-in server

Connects to:
  gate.c - the source of all three builds
  05-static-analysis.md - the gcc options for each of them
  test_packaging.py, test_scripts.py - ask the stand-in server
"""

import threading
from collections.abc import Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope = "session")
def app_port(tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
    """
    The port of a server that listens only where compose.yml publishes the app
    """
    www = tmp_path_factory.mktemp("www")
    (www / "api").mkdir()
    (www / "api" / "challenges").write_text("[]")
    handler = partial(SimpleHTTPRequestHandler, directory = str(www))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target = server.serve_forever, daemon = True).start()
        yield server.server_port
        server.shutdown()


@pytest.fixture(scope = "session")
def gate_path() -> Path:
    return FIXTURES / "gate"


@pytest.fixture(scope = "session")
def gate_bytes(gate_path: Path) -> bytes:
    return gate_path.read_bytes()


@pytest.fixture(scope = "session")
def gate_stripped_path() -> Path:
    return FIXTURES / "gate_stripped"


@pytest.fixture(scope = "session")
def gate_stripped_bytes(gate_stripped_path: Path) -> bytes:
    return gate_stripped_path.read_bytes()


@pytest.fixture(scope = "session")
def gate_hardened_bytes() -> bytes:
    return (FIXTURES / "gate_hardened").read_bytes()
