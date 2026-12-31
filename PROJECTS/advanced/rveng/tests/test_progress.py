"""
©AngelaMos | 2026
test_progress.py

Tests for the stores that remember solved challenges

They run in one thread, so they do not notice if SqliteProgress loses the lock
that it needs behind the API.

Tests:
  SqliteProgress - sessions, solving twice, the file on disk, and :memory:
  InMemoryProgress - remembers what one session has solved

Connects to:
  store.py - the code under test
"""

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
