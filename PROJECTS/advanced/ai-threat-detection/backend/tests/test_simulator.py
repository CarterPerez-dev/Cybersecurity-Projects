"""
©AngelaMos | 2026
test_simulator.py

Tests that the traffic simulator of the demo sends every
request it prints

dev-log/simulate.py talks to a real HTTP server in this
process. Every payload has to arrive with its content intact,
and the line nginx would log for it has to raise an alert,
because that is what the demo is there to show. The simulator
is not part of the backend image, so the tests are skipped
inside it

Connects to:
  dev-log/simulate.py    - send, ATTACK_POOLS, NORMAL_PATHS
  core/detection/rules   - RuleEngine
  core/ingestion/parsers - parse_combined
"""

import importlib.util
import threading
from collections.abc import Iterator
from http.client import InvalidURL
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType
from urllib.parse import unquote

import pytest

from app.core.detection.rules import RuleEngine
from app.core.ingestion.parsers import parse_combined


SIMULATOR = Path(__file__).parents[2] / "dev-log" / "simulate.py"

BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0"
ATTACKS = ["sqli", "xss", "traversal", "cmdi", "log4shell", "ssrf", "xxe"]

pytestmark = pytest.mark.skipif(
    not SIMULATOR.exists(),
    reason = "the simulator is not part of the backend image",
)


class RecordingServer(HTTPServer):
    """
    HTTP server that remembers the request lines it received
    """
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.request_lines: list[str] = []
        self.url = f"http://127.0.0.1:{self.server_port}"


class _Handler(BaseHTTPRequestHandler):
    """
    Answers every GET request with an empty page
    """
    server: RecordingServer

    def do_GET(self) -> None:
        self.server.request_lines.append(self.requestline)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        """
        Keep the test output quiet
        """


@pytest.fixture(scope = "module")
def simulator() -> ModuleType:
    """
    The simulator script as a module
    """
    spec = importlib.util.spec_from_file_location("simulate", SIMULATOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def server() -> Iterator[RecordingServer]:
    """
    A target that is running
    """
    with RecordingServer() as target:
        thread = threading.Thread(target = target.serve_forever)
        thread.start()
        yield target
        target.shutdown()
        thread.join()


def _logged(request_line: str) -> str:
    """
    What nginx writes for a request line
    """
    escaped = request_line.replace("\\", "\\x5C").replace('"', "\\x22")
    return (
        f'172.20.0.1 - - [22/Dec/2026:15:00:00 +0000] "{escaped}" '
        f'200 0 "-" "{BROWSER}"'
    )


def test_every_attack_mode_is_covered(simulator: ModuleType) -> None:
    """
    A new pool of payloads has to be added here
    """
    assert {*simulator.ATTACK_POOLS} == {*ATTACKS}


@pytest.mark.parametrize("attack", ATTACKS)
def test_attack_arrives_and_raises_an_alert(
    simulator: ModuleType,
    server: RecordingServer,
    attack: str,
) -> None:
    """
    Quotes, spaces, and fragments do not keep a payload from being sent
    """
    for payload in simulator.ATTACK_POOLS[attack]:
        assert simulator.send(server.url, payload, user_agent = BROWSER) == 200

        request_line = server.request_lines.pop()
        assert unquote(request_line.split()[1]) == unquote(payload)

        entry = parse_combined(_logged(request_line))
        assert entry is not None
        assert RuleEngine().score_request({}, entry).severity != "LOW", payload


def test_ordinary_traffic_raises_no_alert(
    simulator: ModuleType,
    server: RecordingServer,
) -> None:
    """
    The demo has something to compare the attacks with
    """
    for path in simulator.NORMAL_PATHS:
        assert simulator.send(server.url, path, user_agent = BROWSER) == 200

        entry = parse_combined(_logged(server.request_lines.pop()))
        assert entry is not None
        assert RuleEngine().score_request({}, entry).matched_rules == []


def test_target_that_is_down_is_reported_as_zero(simulator: ModuleType) -> None:
    """
    The simulator checks for 0 before it starts
    """
    assert simulator.send("http://127.0.0.1:1", "/health") == 0


def test_request_that_cannot_be_built_is_an_error(simulator: ModuleType) -> None:
    """
    A mistake in the simulator does not look like a target that is down
    """
    with pytest.raises(InvalidURL):
        simulator.send("http://127.0.0.1:port", "/health")
