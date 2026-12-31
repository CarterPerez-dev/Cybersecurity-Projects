"""
©AngelaMos | 2026
test_download_csic.py

Tests that a dataset file is either complete or not there

Files are fetched from a real HTTP server in this process. It
can hang up in the middle of a file, compress what it sends,
or not have a file. The dataset is far above the size below
which a file counts as suspicious, so a part of it can be as
well, and nothing but the download itself knows that it is
not the whole file

Connects to:
  ml/download_csic - download_csic and the module as a script
"""

import gzip
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from ml import download_csic as download_module
from ml.download_csic import FILES, MIN_FILE_BYTES, download_csic


BACKEND = Path(__file__).resolve().parents[1]
REFUSED_PROXY = "http://127.0.0.1:1"


def _requests(name: str) -> bytes:
    """
    Requests that add up to almost twice the suspicious size
    """
    request = f"GET http://localhost:8080/{name} HTTP/1.1\n\n".encode()
    return request * (2 * MIN_FILE_BYTES // len(request))


CONTENT = {name: _requests(name) for name in FILES}


class DatasetServer(ThreadingHTTPServer):
    """
    HTTP server that has the dataset, and remembers what it was asked for
    """
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.requested: list[str] = []
        self.missing: set[str] = set()
        self.hangs_up_after: int | None = None
        self.compresses = False


class _Handler(BaseHTTPRequestHandler):
    """
    Sends a file, or the first bytes of it
    """
    server: DatasetServer

    def do_GET(self) -> None:
        """
        Answer with the file that is asked for, or with 404 if it is missing
        """
        name = self.path.rpartition("/")[2]
        self.server.requested.append(name)
        if name in self.server.missing:
            self.send_error(404)
            return

        body = CONTENT[name]
        self.send_response(200)
        if self.server.compresses:
            body = gzip.compress(body)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body[: self.server.hangs_up_after])

    def log_message(self, *_args: object) -> None:
        """
        Keep the test output quiet
        """


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[DatasetServer]:
    """
    The place download_csic fetches the files from
    """
    with DatasetServer() as dataset:
        thread = threading.Thread(target = dataset.serve_forever)
        thread.start()
        url = f"http://127.0.0.1:{dataset.server_port}"
        monkeypatch.setattr(download_module, "BASE_URL", url)
        yield dataset
        dataset.shutdown()
        thread.join()


def _files(directory: Path) -> dict[str, bytes]:
    """
    Everything in the directory, with its content
    """
    return {path.name: path.read_bytes() for path in directory.iterdir()}


def test_interrupted_download_is_not_kept(
    server: DatasetServer,
    tmp_path: Path,
) -> None:
    """
    The part that arrived is discarded, and the next run fetches the file. So
    does a run after one that was killed and could not clean up
    """
    server.hangs_up_after = MIN_FILE_BYTES + 1
    assert download_csic(tmp_path) is False
    assert _files(tmp_path) == {}

    (tmp_path / FILES[0]).with_suffix(".part").write_text("left behind")
    server.hangs_up_after = None
    assert download_csic(tmp_path) is True
    assert _files(tmp_path) == CONTENT


def test_complete_files_are_not_fetched_again(
    server: DatasetServer,
    tmp_path: Path,
) -> None:
    """
    A run that was missing one file only fetches that one
    """
    server.missing = {FILES[1]}
    assert download_csic(tmp_path) is False
    assert _files(tmp_path).keys() == CONTENT.keys() - server.missing

    server.missing = set()
    server.requested.clear()
    assert download_csic(tmp_path) is True
    assert server.requested == [FILES[1]]
    assert _files(tmp_path) == CONTENT


def test_compressed_transfer_is_complete(
    server: DatasetServer,
    tmp_path: Path,
) -> None:
    """
    Content-Length is then the size of what is sent, not of the file
    """
    server.compresses = True

    assert download_csic(tmp_path) is True
    assert _files(tmp_path) == CONTENT


def test_command_fails_without_the_dataset(tmp_path: Path) -> None:
    """
    The exit code tells a script that there is nothing to train on. A proxy
    that does not exist keeps the test off the network
    """
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.lower().endswith("_proxy")
    }
    result = subprocess.run(
        [sys.executable,
         "-m",
         "ml.download_csic"],
        cwd = tmp_path,
        env = {
            **environment,
            "PYTHONPATH": str(BACKEND),
            "HTTPS_PROXY": REFUSED_PROXY,
        },
        capture_output = True,
        text = True,
    )

    assert result.returncode == 1
    assert f"Error downloading {FILES[0]}" in result.stdout
    assert _files(tmp_path / download_module.DATASET_DIR) == {}
