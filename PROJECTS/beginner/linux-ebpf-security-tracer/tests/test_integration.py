"""
©AngelaMos | 2026
test_integration.py
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest


TRACER = Path(sys.executable).with_name("ebpf-tracer")
START_LIMIT_SEC = 60
STOP_LIMIT_SEC = 5
RETRY_SEC = 0.5

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.geteuid() != 0,
        reason = "loading eBPF programs needs root",
    ),
]


class TestRunningKernel:
    """
    Tests for the installed command with its probes in the running kernel
    """
    def test_real_command_is_traced(self, tmp_path):
        """
        Reports what cat does, never the tracer itself, and obeys Ctrl+C
        """
        target = tmp_path / "target"
        target.touch()
        log = tmp_path / "events.jsonl"
        with log.open("w") as stdout:
            tracer = subprocess.Popen([TRACER, "-f", "json"], stdout = stdout)

        try:
            deadline = time.monotonic() + START_LIMIT_SEC
            while str(target) not in log.read_text():
                assert tracer.poll() is None, "the tracer ended while starting"
                assert time.monotonic() < deadline, "no event arrived"
                subprocess.run(["cat", target.name], cwd = tmp_path, check = True)
                time.sleep(RETRY_SEC)

            tracer.send_signal(signal.SIGINT)
            assert tracer.wait(timeout = STOP_LIMIT_SEC) == 0
        finally:
            tracer.kill()
            tracer.wait()

        events = [json.loads(line) for line in log.read_text().splitlines()]
        opened = next(e for e in events if e.get("filename") == str(target))
        started = [
            e["filename"]
            for e in events
            if e["event_type"] == "execve" and e["pid"] == opened["pid"]
        ]
        assert (opened["event_type"], opened["comm"]) == ("openat", "cat")
        assert started[-1].endswith("/cat")
        assert tracer.pid not in {e["pid"] for e in events}
