"""
©AngelaMos | 2026
conftest.py
"""
from __future__ import annotations

import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from src.main import app
from src.processor import TracerEvent

from .fake_bcc import FakeBPF
from .native_probes import NativeProbes, compile_probes


@pytest.fixture()
def make_event():
    """
    Factory for creating TracerEvent instances in tests
    """
    def _make(
        event_type: str = "execve",
        category: str = "process",
        pid: int = 1000,
        ppid: int = 999,
        uid: int = 1000,
        gid: int = 1000,
        comm: str = "test",
        filename: str = "",
        addr_v4: str = "",
        port: int = 0,
        protocol: int = 0,
        socket_type: int = 0,
        target_uid: int = 0,
        target_gid: int = 0,
        ptrace_request: int = 0,
        target_pid: int = 0,
        flags: int = 0,
        severity: str = "LOW",
    ) -> TracerEvent:
        return TracerEvent(
            timestamp = datetime.now(tz = timezone.utc),
            event_type = event_type,
            category = category,
            pid = pid,
            ppid = ppid,
            uid = uid,
            gid = gid,
            username = "testuser",
            comm = comm,
            filename = filename,
            addr_v4 = addr_v4,
            port = port,
            protocol = protocol,
            socket_type = socket_type,
            target_uid = target_uid,
            target_gid = target_gid,
            ptrace_request = ptrace_request,
            target_pid = target_pid,
            flags = flags,
            severity = severity,
        )

    return _make


@pytest.fixture()
def rename_process():
    """
    Give this process another name and restore the old one afterwards
    """
    comm = Path("/proc/self/comm")
    original = comm.read_bytes().removesuffix(b"\n")
    yield comm.write_bytes
    comm.write_bytes(original)


@pytest.fixture(scope = "session")
def probe_library(tmp_path_factory):
    """
    Compile the eBPF probes once with the host C compiler
    """
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("the probe tests need a C compiler")
    return compile_probes(compiler, tmp_path_factory.mktemp("probes"))


@pytest.fixture()
def probes(probe_library):
    """
    Provide the compiled probes with a fresh process context
    """
    return NativeProbes(probe_library)


@pytest.fixture()
def fake_bcc(monkeypatch):
    """
    Replace the bcc module with an in-process stand-in
    """
    monkeypatch.setattr(FakeBPF, "loaded", [])
    monkeypatch.setattr(FakeBPF, "submitted", [])
    monkeypatch.setitem(sys.modules, "bcc", SimpleNamespace(BPF = FakeBPF))
    return FakeBPF


@pytest.fixture()
def run_tracer(fake_bcc, monkeypatch):
    """
    Run the command line tool as root over a list of kernel records
    """
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def _run(args, *submitted, charset = "utf-8"):
        fake_bcc.submitted.extend(submitted)
        runner = CliRunner(charset = charset, env = {"COLUMNS": "80"})
        return runner.invoke(app, args)

    return _run
