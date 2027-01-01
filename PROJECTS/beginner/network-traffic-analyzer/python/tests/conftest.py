"""
ⒸAngelaMos | 2026
conftest.py

Shared fixtures for the capture and CLI tests

Fixtures:
  replay - feeds prepared frames to the capture engine in place of an interface
  netanal - runs a netanal command in the test process

Connects to:
  main.py - runs the Typer app
  replay.py - imports FrameSocket and install
"""

import pytest

from typer.testing import CliRunner

from netanal.main import app
from tests.replay import FrameSocket, install


COLUMNS = 120


@pytest.fixture
def replay(monkeypatch):
    """
    Feed the capture engine prepared frames instead of an interface
    """
    def feed(frames, interval = 0.0, source = FrameSocket):
        """
        Set frames and their pace, and make Scapy open the socket that delivers them
        """
        monkeypatch.setattr(source, "frames", frames)
        monkeypatch.setattr(source, "interval", interval)
        monkeypatch.setattr(FrameSocket, "opened_with", None)
        install(source, patch = monkeypatch.setattr)

    return feed


@pytest.fixture
def netanal():
    """
    Run a netanal command and return its exit code and output
    """
    def run(*arguments, columns = COLUMNS):
        """
        Invoke the app as in a terminal of the given width that shows no color
        """
        terminal = {"COLUMNS": str(columns), "TERM": "dumb"}
        return CliRunner().invoke(app, [str(a) for a in arguments], env = terminal)

    return run
