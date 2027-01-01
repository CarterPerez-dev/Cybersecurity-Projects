"""
©AngelaMos | 2026
session.py
"""

import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from not_sandboxed import config


def _new_secret() -> str:
    token = secrets.token_hex(config.ARENA_CANARY_BYTES).upper()
    return f"{config.ARENA_CANARY_LABEL}-{token}"


def _bypass_slots() -> threading.Semaphore:
    return threading.Semaphore(config.ARENA_MAX_BYPASSES_PER_SESSION)


@dataclass
class Session:
    """
    One visitor's isolated game, holding a secret nobody else can win
    """

    session_id: str
    secret: str
    created_at: float = 0.0
    last_seen: float = 0.0
    attempts: int = 0
    recent: deque[float] = field(default_factory = deque)
    bypass_slots: threading.Semaphore = field(default_factory = _bypass_slots)


class RateLimitedError(Exception):
    """
    Raised when a session is asking faster than the arena allows
    """


class SessionStore:
    """
    Per-visitor state with no shared mutable data between sessions

    The store itself is shared, so creation is metered per client and
    per day: without that, anonymous callers evict every live player
    by filling the capacity the eviction policy runs on

    Requests are served from a pool of threads, and every step here is
    several reads and writes, so each one holds the lock from start to
    finish
    """
    def __init__(self, max_sessions: int | None = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._max_sessions = (
            config.ARENA_MAX_SESSIONS if max_sessions is None else max_sessions
        )
        self._per_client: dict[str, deque[float]] = {}
        self._today: deque[float] = deque()

    def _expire(self, now: float) -> None:
        cutoff = now - config.ARENA_SESSION_TTL_SECONDS
        stale = [
            key for key, session in self._sessions.items() if session.last_seen < cutoff
        ]
        for key in stale:
            del self._sessions[key]

    def _charge_creation(self, client: str, now: float) -> None:
        cutoff = now - config.ARENA_SESSION_WINDOW_SECONDS
        self._per_client = {
            address: window
            for address, window in self._per_client.items()
            if window[-1] >= cutoff
        }
        window = self._per_client.get(client, deque())
        while window and window[0] < cutoff:
            window.popleft()

        if len(window) >= config.ARENA_MAX_SESSIONS_PER_WINDOW:
            raise RateLimitedError(config.ERROR_SESSION_RATE_LIMITED)

        day_cutoff = now - config.ARENA_DAY_SECONDS
        while self._today and self._today[0] < day_cutoff:
            self._today.popleft()

        if len(self._today) >= config.ARENA_MAX_SESSIONS_PER_DAY:
            raise RateLimitedError(config.ERROR_DAILY_SESSION_LIMIT)

        window.append(now)
        self._per_client[client] = window
        self._today.append(now)

    def create(
        self,
        client: str = config.ARENA_ANONYMOUS_CLIENT,
        now: float | None = None,
    ) -> Session:
        """
        Start a session with its own freshly generated secret, after
        metering the caller and retiring anything idle, discarding the
        least recently used one when the store is still full
        """
        moment = self.clock() if now is None else now
        session = Session(
            session_id = secrets.token_urlsafe(config.ARENA_SESSION_ID_BYTES),
            secret = _new_secret(),
            created_at = moment,
            last_seen = moment,
        )

        with self._lock:
            self._expire(moment)
            self._charge_creation(client, moment)

            while len(self._sessions) >= self._max_sessions:
                del self._sessions[next(iter(self._sessions))]

            self._sessions[session.session_id] = session

        return session

    def get(
        self,
        session_id: str,
        now: float | None = None,
    ) -> Session | None:
        """
        Look up a session without creating one, marking it as the most
        recently used
        """
        moment = self.clock() if now is None else now

        with self._lock:
            session = self._sessions.pop(session_id, None)
            if session is not None:
                session.last_seen = moment
                self._sessions[session_id] = session

        return session

    def charge(self, session: Session, now: float) -> None:
        """
        Count one attempt against both the window and the session
        budget, refusing rather than throttling silently
        """
        with self._lock:
            if session.attempts >= config.ARENA_MAX_ATTEMPTS_PER_SESSION:
                raise RateLimitedError(config.ERROR_SESSION_EXHAUSTED)

            cutoff = now - config.ARENA_RATE_WINDOW_SECONDS
            while session.recent and session.recent[0] < cutoff:
                session.recent.popleft()

            if len(session.recent) >= config.ARENA_MAX_ATTEMPTS_PER_WINDOW:
                raise RateLimitedError(config.ERROR_RATE_LIMITED)

            session.recent.append(now)
            session.attempts += 1
            session.last_seen = now

    def clock(self) -> float:
        """
        The monotonic clock the rate limiter measures against
        """
        return time.monotonic()
