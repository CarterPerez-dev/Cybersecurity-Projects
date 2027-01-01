"""
©AngelaMos | 2026
test_progress.py

Tests for the stores that remember solved challenges

They run in one thread, so they do not notice if SqliteProgress loses the lock
that it needs behind the API.

Tests:
  SqliteProgress - sessions, solving twice, failed commits, disk, and :memory:
  InMemoryProgress - remembers what one session has solved

Connects to:
  store.py - the code under test
"""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from rveng.api.store import IN_MEMORY_DB, InMemoryProgress, SqliteProgress


def test_sqlite_marks_and_reads_back(tmp_path: Path):
    progress = SqliteProgress(tmp_path / "p.db")
    progress.mark_solved("s1", "05-find-the-gate")
    assert progress.solved("s1") == {"05-find-the-gate"}


def test_sqlite_isolates_sessions(tmp_path: Path):
    progress = SqliteProgress(tmp_path / "p.db")
    progress.mark_solved("s1", "05-find-the-gate")
    progress.mark_solved("s2", "03-flip-the-gate")
    assert progress.solved("s1") == {"05-find-the-gate"}
    assert progress.solved("s2") == {"03-flip-the-gate"}


def test_sqlite_mark_is_idempotent(tmp_path: Path):
    progress = SqliteProgress(tmp_path / "p.db")
    progress.mark_solved("s1", "05-find-the-gate")
    progress.mark_solved("s1", "05-find-the-gate")
    assert progress.solved("s1") == {"05-find-the-gate"}


def test_sqlite_persists_across_instances(tmp_path: Path):
    db = tmp_path / "p.db"
    SqliteProgress(db).mark_solved("s1", "05-find-the-gate")
    reopened = SqliteProgress(db)
    assert reopened.solved("s1") == {"05-find-the-gate"}


def test_sqlite_rolls_back_a_failed_commit(tmp_path: Path):
    db = tmp_path / "p.db"
    progress = SqliteProgress(db)
    progress._conn.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(db)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM solved").fetchall()
        with pytest.raises(sqlite3.OperationalError, match = "locked"):
            progress.mark_solved("s1", "c1")

    assert progress.solved("s1") == set()
    progress.mark_solved("s2", "c2")
    reopened = SqliteProgress(db)
    assert reopened.solved("s1") == set()
    assert reopened.solved("s2") == {"c2"}


def test_sqlite_unknown_session_is_empty(tmp_path: Path):
    progress = SqliteProgress(tmp_path / "p.db")
    assert progress.solved("nobody") == set()


def test_sqlite_in_memory_creates_no_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.chdir(tmp_path)
    progress = SqliteProgress(IN_MEMORY_DB)
    progress.mark_solved("s1", "05-find-the-gate")
    assert progress.solved("s1") == {"05-find-the-gate"}
    assert not any(tmp_path.iterdir())


def test_in_memory_and_sqlite_share_the_protocol(tmp_path: Path):
    for progress in (InMemoryProgress(), SqliteProgress(tmp_path / "p.db")):
        progress.mark_solved("s1", "c1")
        assert progress.solved("s1") == {"c1"}
