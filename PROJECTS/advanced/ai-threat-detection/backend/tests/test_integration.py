"""
©AngelaMos | 2026
test_integration.py

End-to-end tests covering the full path from log file
write through tailer, pipeline, and database storage

integration_env fixture creates a temp log file, in-memory
SQLite, fake Redis, AlertDispatcher, RuleEngine, Pipeline,
and LogTailer wired together. Tests write nginx-format log
lines (normal, SQLi, XSS, path traversal) to the file, wait
until the pipeline has dispatched every one of them and the
dispatcher has nothing left to store, and read
the stored ThreatEvent rows. Validates that MEDIUM+ threats
are persisted, LOW severity requests are not stored, and
stored events have a severity, score, and matched_rules, and
the correct feature_vector length and source_ip

Connects to:
  core/ingestion/tailer    - LogTailer
  core/ingestion/pipeline  - Pipeline
  core/alerts/dispatcher   - AlertDispatcher
  core/detection/rules     - RuleEngine
  models/threat_event      - ThreatEvent
"""

import asyncio
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from fakeredis.aioredis import FakeRedis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import SQLModel

from app.core.alerts.dispatcher import AlertDispatcher
from app.core.detection.rules import RuleEngine
from app.core.ingestion import tailer as tailer_module
from app.core.ingestion.pipeline import Pipeline
from app.core.ingestion.tailer import LogTailer
from app.models.threat_event import ThreatEvent


POLL_SECONDS = 0.02
TIMEOUT_SECONDS = 10

NORMAL_LINE = (
    "192.168.1.100 - - [11/Feb/2026:10:00:00 +0000] "
    '"GET /index.html HTTP/1.1" 200 4523 "-" '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"'
)

SQLI_LINE = (
    "198.51.100.10 - - [11/Feb/2026:10:00:01 +0000] "
    '"GET /search?q=1%27+OR+1=1-- HTTP/1.1" 200 5678 "-" '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"'
)

XSS_LINE = (
    "198.51.100.11 - - [11/Feb/2026:10:00:02 +0000] "
    '"GET /comment?text=<script>alert(1)</script> HTTP/1.1" 200 3210 "-" '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"'
)

PATH_TRAVERSAL_LINE = (
    "198.51.100.12 - - [11/Feb/2026:10:00:03 +0000] "
    '"GET /../../etc/passwd HTTP/1.1" 400 230 "-" '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"'
)


def _write_lines(log_path: str, *lines: str) -> None:
    """
    Append lines to the log file
    """
    with open(log_path, "a") as f:
        for line in lines:
            f.write(line + "\n")


@pytest.fixture
async def integration_env(monkeypatch: pytest.MonkeyPatch):
    """
    Full-stack integration environment with in-memory DB,
    fake Redis, pipeline, and temp log directory
    """
    monkeypatch.setattr(tailer_module, "POLL_INTERVAL_SECONDS", POLL_SECONDS)

    tmp_dir = tempfile.mkdtemp()
    log_path = os.path.join(tmp_dir, "access.log")
    Path(log_path).touch()

    fake_redis = FakeRedis(decode_responses = True)
    engine = create_async_engine(
        "sqlite+aiosqlite://",
        connect_args = {"check_same_thread": False},
        poolclass = StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    session_factory = async_sessionmaker(
        engine,
        class_ = AsyncSession,
        expire_on_commit = False,
    )

    dispatcher = AlertDispatcher(fake_redis, session_factory)
    rule_engine = RuleEngine()

    pipeline = Pipeline(
        redis_client = fake_redis,
        rule_engine = rule_engine,
        on_result = dispatcher.dispatch,
    )
    await pipeline.start()

    tailer = LogTailer(log_path, pipeline.raw_queue)
    tailer.start()

    yield {
        "log_path": log_path,
        "pipeline": pipeline,
        "dispatcher": dispatcher,
        "tailer": tailer,
        "session_factory": session_factory,
        "engine": engine,
    }

    await tailer.stop()
    await pipeline.stop()
    await engine.dispose()
    shutil.rmtree(tmp_dir, ignore_errors = True)


async def _stored_after(env: dict, *lines: str) -> list[ThreatEvent]:
    """
    Events in the database once the backend is done with these log lines
    """
    _write_lines(env["log_path"], *lines)
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while env["pipeline"].stats["dispatched"] < len(lines):
            await asyncio.sleep(0.01)
        await env["dispatcher"].stop()
    async with env["session_factory"]() as session:
        return list((await session.execute(select(ThreatEvent))).scalars())


@pytest.mark.asyncio
async def test_tailer_to_db_end_to_end(integration_env) -> None:
    """
    Write log lines to a file - tailer picks them up - pipeline processes -
    dispatcher stores MEDIUM+ threats in the database
    """
    events = await _stored_after(
        integration_env,
        NORMAL_LINE,
        SQLI_LINE,
        XSS_LINE,
        PATH_TRAVERSAL_LINE,
    )

    assert {event.source_ip
            for event in events} == {
                "198.51.100.10",
                "198.51.100.11",
                "198.51.100.12",
            }
    assert len(events) == 3


@pytest.mark.asyncio
async def test_only_medium_plus_stored(integration_env) -> None:
    """
    Normal (LOW severity) requests are NOT stored in the database.
    Only MEDIUM and HIGH severity threats are persisted
    """
    lines = [
        f"192.168.1.{i + 1} - - [11/Feb/2026:10:00:0{i} +0000] "
        f'"GET /page/{i} HTTP/1.1" 200 1234 "-" '
        f'"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"' for i in range(5)
    ]

    assert await _stored_after(integration_env, *lines) == []


@pytest.mark.asyncio
async def test_stored_threats_have_correct_fields(integration_env) -> None:
    """
    Stored threat events have populated severity, score, and matched rules
    """
    [event] = await _stored_after(integration_env, SQLI_LINE)

    assert event.severity in ("HIGH", "MEDIUM")
    assert event.threat_score >= 0.5
    assert len(event.matched_rules) > 0
    assert len(event.feature_vector) == 35
    assert event.source_ip == "198.51.100.10"
