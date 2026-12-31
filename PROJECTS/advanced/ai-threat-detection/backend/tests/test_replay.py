"""
©AngelaMos | 2026
test_replay.py

Tests that vigil replay delivers a log file, and says so when
it could not

The command runs against the real application in the same
process, so authentication and the queue behind /ingest/batch
are the ones a server has. The queue is drained by a fixed
number of lines after each request, which stands for a
pipeline that keeps up, falls behind, or hangs

Connects to:
  cli/main   - replay command
  api/ingest - POST /ingest/batch
"""

import asyncio
from collections.abc import Callable
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from typer.testing import CliRunner, Result

from app.config import settings
from app.factory import create_app
from cli import main as cli_module


API_KEY = "a-real-secret"
LINES = [f"line {i}" for i in range(50)]


class Server:
    """
    The application, and the lines its pipeline has taken from the queue
    """
    def __init__(self, queue_size: int, lines_per_request: int) -> None:
        self._app = create_app()
        self._queue: asyncio.Queue[str] = asyncio.Queue(queue_size)
        self._app.state.pipeline = SimpleNamespace(raw_queue = self._queue)
        self._lines_per_request = lines_per_request
        self.processed: list[str] = []
        self.urls: set[str] = set()

    def answer(self, request: httpx.Request) -> httpx.Response:
        """
        Pass a request to the application, then let the pipeline work
        """
        self.urls.add(str(request.url))
        response = asyncio.run(self._forward(request))
        for _ in range(min(self._lines_per_request, self._queue.qsize())):
            self.processed.append(self._queue.get_nowait())
        return response

    async def _forward(self, request: httpx.Request) -> httpx.Response:
        """
        Send a request to the application, and return a copy of its answer
        """
        transport = httpx.ASGITransport(app = self._app)
        async with httpx.AsyncClient(transport = transport) as client:
            response = await client.request(
                request.method,
                request.url,
                headers = request.headers,
                content = request.content,
            )
        return httpx.Response(response.status_code, json = response.json())


@pytest.fixture
def serve(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Server]:
    """
    Start a server that wants the API key, and connect the command to it
    """
    monkeypatch.setattr(settings, "api_key", API_KEY)
    monkeypatch.setattr(cli_module, "REPLAY_WAIT_SECONDS", 0)

    def start(queue_size: int = 1000, lines_per_request: int = 1000) -> Server:
        """
        Create a server, and have every httpx.Client send its requests there
        """
        server = Server(queue_size, lines_per_request)
        transport = httpx.MockTransport(server.answer)
        monkeypatch.setattr(
            httpx,
            "Client",
            partial(httpx.Client,
                    transport = transport)
        )
        return server

    return start


def _replay(tmp_path: Path, *options: str) -> Result:
    """
    Run the command on a log file with LINES in it
    """
    log = tmp_path / "access.log"
    log.write_text("\n".join(LINES) + "\n")
    return CliRunner().invoke(
        cli_module.app,
        ["replay",
         "--log-file",
         str(log),
         *options],
    )


def test_every_line_is_delivered(tmp_path: Path, serve: Callable[..., Server]) -> None:
    """
    The configured API key opens the server
    """
    server = serve()
    result = _replay(tmp_path)

    assert result.exit_code == 0
    assert "Replayed 50/50 lines" in result.output
    assert server.processed == LINES


def test_lines_go_to_the_configured_server(
    tmp_path: Path,
    serve: Callable[...,
                    Server],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Without --url, the server is the one at HOST and PORT
    """
    monkeypatch.setattr(settings, "host", "10.0.0.5")
    monkeypatch.setattr(settings, "port", 36969)
    monkeypatch.setattr(settings, "allowed_origins", "http://site:8000")
    server = serve()
    assert _replay(tmp_path).exit_code == 0
    assert server.urls == {"http://10.0.0.5:36969/ingest/batch"}

    server = serve()
    assert _replay(tmp_path, "--url", "http://site:8000").exit_code == 0
    assert server.urls == {"http://site:8000/ingest/batch"}


def test_full_queue_is_waited_for(tmp_path: Path, serve: Callable[..., Server]) -> None:
    """
    Lines the server did not take are sent again, and no line twice
    """
    server = serve(queue_size = 12, lines_per_request = 5)
    result = _replay(tmp_path, "--batch-size", "20")

    assert result.exit_code == 0
    assert "Replayed 50/50 lines" in result.output
    rest = [server._queue.get_nowait() for _ in range(server._queue.qsize())]
    assert server.processed + rest == LINES


def test_server_that_takes_nothing_more_is_given_up(
    tmp_path: Path,
    serve: Callable[...,
                    Server],
) -> None:
    """
    The command reports what was accepted, not what it sent
    """
    serve(queue_size = 10, lines_per_request = 0)
    result = _replay(tmp_path, "--batch-size", "20")

    assert result.exit_code == 1
    assert "Replayed 10/50 lines" in result.output


def test_refused_key_is_an_error(tmp_path: Path, serve: Callable[..., Server]) -> None:
    """
    --api-key takes precedence, and a wrong one fails the command
    """
    server = serve()
    result = _replay(tmp_path, "--api-key", "wrong")

    assert result.exit_code == 1
    assert "401" in result.output
    assert "Replayed 0/50 lines" in result.output
    assert server.processed == []


def test_unknown_name_of_a_server_is_an_error_with_a_reason(
    tmp_path: Path,
    serve: Callable[...,
                    Server],
) -> None:
    """
    A server only answers to its own names, and says where to enter another one
    """
    server = serve()
    result = _replay(tmp_path, "--url", "http://site:8000")

    assert result.exit_code == 1
    assert "421" in result.output
    assert "ALLOWED_ORIGINS" in result.output
    assert server.processed == []


def test_unreachable_server_is_an_error(tmp_path: Path) -> None:
    """
    Without a server the command ends with a message, not with a traceback
    """
    result = _replay(tmp_path, "--url", "http://127.0.0.1:1")

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert "Error: " in result.output
