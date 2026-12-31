"""
©AngelaMos | 2026
store.py

Loads the challenges, and remembers who has solved which

The folders are read once, at startup, and a broken one is left out with a
warning in the log. SqliteProgress has its default file in data/, where both
compose files mount a volume. Elsewhere it would be lost with the container. The
routes run in several threads and share its one connection behind a lock.

Key exports:
  load_store(), load_challenge() - read all challenge folders, or one
  ChallengeStore - the loaded challenges by id
  ProgressStore - what a store needs to have if a host brings its own
  SqliteProgress, InMemoryProgress - the two stores of rveng

Connects to:
  schemas.py - ChallengeManifest checks challenge.json
  challenge.py, patch.py - Challenge, and the known-good file of a patch
  app.py, routes.py - create the stores, and ask them
"""

import logging
import sqlite3
import threading
from pathlib import Path
from typing import Protocol

from rveng.api.schemas import (
    ChallengeManifest,
    FoundValueAnswer,
    IdentifiedSymbolAnswer,
    ManifestAnswer,
    PatchedBytesAnswer,
)
from rveng.engine import patch
from rveng.engine.challenge import (
    AnswerSpec,
    Challenge,
    FoundValue,
    IdentifiedSymbol,
    PatchedBytes,
)


log = logging.getLogger(__name__)

MANIFEST = "challenge.json"
TARGET = "target"
SOURCE = "source.c"

DATA_DIR = "data"
DB_FILENAME = "progress.db"
DEFAULT_DB_PATH = Path(__file__).resolve().parents[3] / DATA_DIR / DB_FILENAME
IN_MEMORY_DB = ":memory:"
CREATE_SOLVED = (
    "CREATE TABLE IF NOT EXISTS solved ("
    "session TEXT NOT NULL, "
    "challenge_id TEXT NOT NULL, "
    "PRIMARY KEY (session, challenge_id))"
)
INSERT_SOLVED = "INSERT OR IGNORE INTO solved (session, challenge_id) VALUES (?, ?)"
SELECT_SOLVED = "SELECT challenge_id FROM solved WHERE session = ?"


class ChallengeError(ValueError):
    """
    Raised when a challenge asset directory is malformed
    """


def _build_answer(answer: ManifestAnswer, binary: bytes) -> AnswerSpec:
    """
    Turn the answer from challenge.json into what the grader works with
    """
    match answer:
        case FoundValueAnswer():
            return FoundValue(answer.expected)
        case IdentifiedSymbolAnswer():
            return IdentifiedSymbol(answer.name)
        case PatchedBytesAnswer():
            replacement = bytes.fromhex(answer.patch)
            known_good = patch.apply(binary, answer.offset, replacement)
            return PatchedBytes(offset = answer.offset, known_good = known_good)


def load_challenge(directory: Path) -> Challenge:
    """
    Load one challenge from its asset directory
    """
    try:
        manifest_json = (directory / MANIFEST).read_bytes()
        manifest = ChallengeManifest.model_validate_json(manifest_json)
        binary = (directory / TARGET).read_bytes()
        source = (directory / SOURCE).read_text(encoding = "utf-8")
        return Challenge(
            id = manifest.id,
            module = manifest.module,
            title = manifest.title,
            mission = manifest.mission,
            binary = binary,
            source = source,
            answer = _build_answer(manifest.answer,
                                   binary),
            gate = manifest.gate,
        )
    except (OSError, ValueError) as exc:
        raise ChallengeError(f"malformed challenge in {directory}: {exc}") from exc


class ChallengeStore:
    """
    An in-memory registry of loaded challenges keyed by id
    """
    def __init__(self, challenges: list[Challenge]):
        self._by_id = {c.id: c for c in challenges}

    def list(self) -> list[Challenge]:
        """
        Return all challenges, sorted by id
        """
        return sorted(self._by_id.values(), key = lambda c: c.id)

    def get(self, challenge_id: str) -> Challenge | None:
        """
        Return the challenge with this id, or None
        """
        return self._by_id.get(challenge_id)


def load_store(root: Path) -> ChallengeStore:
    """
    Load every challenge directory under root into a store
    """
    challenges: dict[str, Challenge] = {}
    for directory in sorted(root.iterdir()):
        try:
            challenge = load_challenge(directory)
        except ChallengeError as exc:
            log.warning("skipping challenge: %s", exc)
            continue
        if challenge.id in challenges:
            log.warning("skipping challenge: %s reuses id %s", directory, challenge.id)
            continue
        challenges[challenge.id] = challenge
    return ChallengeStore(list(challenges.values()))


class ProgressStore(Protocol):
    """
    Persistence boundary for solved-challenge tracking
    """
    def mark_solved(self, session: str, challenge_id: str) -> None:
        """
        Remember that a session has solved a challenge
        """
        ...

    def solved(self, session: str) -> set[str]:
        """
        Return the ids of the challenges that a session has solved
        """
        ...


class InMemoryProgress:
    """
    A process-local progress store used for tests and ephemeral runs
    """
    def __init__(self) -> None:
        self._solved: dict[str, set[str]] = {}

    def mark_solved(self, session: str, challenge_id: str) -> None:
        """
        Add the challenge to the set of the session
        """
        self._solved.setdefault(session, set()).add(challenge_id)

    def solved(self, session: str) -> set[str]:
        """
        Return a copy of the set of the session
        """
        return set(self._solved.get(session, set()))


class SqliteProgress:
    """
    A SQLite-backed progress store durable across restarts
    """
    def __init__(self, path: Path | str = DEFAULT_DB_PATH):
        self._path = str(path)
        if self._path != IN_MEMORY_DB:
            Path(self._path).parent.mkdir(parents = True, exist_ok = True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._path, check_same_thread = False)
        self._conn.execute(CREATE_SOLVED)
        self._conn.commit()

    def mark_solved(self, session: str, challenge_id: str) -> None:
        """
        Add a row, unless the session has solved the challenge before
        """
        with self._lock:
            self._conn.execute(INSERT_SOLVED, (session, challenge_id))
            self._conn.commit()

    def solved(self, session: str) -> set[str]:
        """
        Read the ids of a session from the table
        """
        with self._lock:
            rows = self._conn.execute(SELECT_SOLVED,
                                      (session,
                                       )).fetchall()
        return {row[0] for row in rows}
