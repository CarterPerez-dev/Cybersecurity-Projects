"""
©AngelaMos | 2026
dispatcher.py

Alert dispatcher routing scored threat events to storage,
Redis pub/sub, and structured logging

AlertDispatcher.dispatch receives a ScoredRequest from the pipeline,
classifies severity via classify_severity, logs every event with
credentials masked, and for MEDIUM+ severity publishes a
WebSocketAlert JSON payload to the ALERTS_CHANNEL for real-time
WebSocket relay. No alert may wait for a database that is slow, so
the event only goes on a list, and a task of its own persists that
to PostgreSQL via create_threat_event. Requests below MEDIUM are
offered to the NormalSampler as training data

The list has MAX_WAITING_EVENTS places. If it is full, dispatch
waits for one, and the pipeline behind it as well. During an outage
an event that finds none is given up. An attempt that got no answer
may have worked. The next one has the same ID then, which the
primary key refuses, so no event is stored twice

A request that matched only behavioral rules is one of many:
a scan or a flood makes every request of that client match.
_is_repeat therefore lets one through per client, rule, and
severity in each BEHAVIOR_ALERT_WINDOW_SECONDS, using keys in
Redis. The window follows the timestamps in the log, so a
replayed log raises the same alerts as the live one. Threats
that are not stored are counted for the statistics

Every command to Redis goes through the RedisBreaker that the
pipeline uses as well. During an outage the event is stored,
and what needs Redis is skipped without waiting for it

Connects to:
  factory.py                - creates it, and stops it after
                               the pipeline
  api/health                - store_errors
  core/alerts/__init__      - ALERTS_CHANNEL
  core/database             - SessionFactory, and the errors of
                               an outage
  core/detection/ensemble   - classify_severity
  core/ingestion/pipeline   - ScoredRequest dataclass
  core/log_config           - Throttle for repeated warnings
  core/redaction            - redact_query, redact_url
  core/redis_manager        - RedisBreaker
  schemas/websocket         - WebSocketAlert model
  services/stats_service    - count_unstored
  services/threat_service   - create_threat_event
  services/training_service - NormalSampler
"""

import asyncio
import logging
from collections import deque
from contextlib import suppress

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy.exc import IntegrityError

from app.core.alerts import ALERTS_CHANNEL
from app.core.database import (
    DATABASE_RETRY_SECONDS,
    DatabaseOutageError,
    DatabaseUnavailableError,
    SessionFactory,
)
from app.core.detection.ensemble import classify_severity
from app.core.ingestion.pipeline import ScoredRequest
from app.core.log_config import Throttle
from app.core.redaction import redact_query, redact_url
from app.core.redis_manager import RedisBreaker
from app.schemas.websocket import WebSocketAlert
from app.services.stats_service import count_unstored
from app.services.threat_service import create_threat_event
from app.services.training_service import NormalSampler


logger = logging.getLogger(__name__)

BEHAVIOR_ALERT_WINDOW_SECONDS = 600
MAX_WAITING_EVENTS = 1000


class AlertDispatcher:
    """
    Routes scored threat events to storage, pub/sub,
    and structured logging

    MEDIUM+ severity events are persisted to PostgreSQL
    and published to the Redis alerts channel for
    WebSocket relay. All events are logged to stdout
    """
    def __init__(
        self,
        redis_client: aioredis.Redis[str],
        session_factory: SessionFactory,
        redis_breaker: RedisBreaker | None = None,
    ) -> None:
        self._redis = redis_client
        self._redis_breaker = redis_breaker or RedisBreaker()
        self._session_factory = session_factory
        self._sampler = NormalSampler(redis_client, self._redis_breaker)
        self._throttle = Throttle()
        self._waiting: deque[ScoredRequest] = deque()
        self._has_moved = asyncio.Event()
        self._is_away = False
        self._is_stopping = asyncio.Event()
        self._storing: asyncio.Task[None] | None = None
        self.store_errors = 0

    async def stop(self) -> None:
        """
        Store what still waits, and count what has to be given up
        """
        self._is_stopping.set()
        if self._storing is not None:
            await asyncio.wait([self._storing])
        if self._waiting:
            logger.warning(
                "%d threats are counted, but not stored, because PostgreSQL is away",
                len(self._waiting),
            )
        while self._waiting:
            await self._count_unstored(self._waiting.popleft())

    async def dispatch(self, scored: ScoredRequest) -> None:
        """
        Handle a scored request from the pipeline's
        dispatch stage
        """
        severity = classify_severity(scored.final_score)

        logger.info(
            "threat_event",
            extra = {
                "fields": {
                    "severity": severity,
                    "score": round(scored.final_score,
                                   3),
                    "mode": scored.detection_mode,
                    "rules": scored.rule_result.matched_rules,
                    "ip": scored.entry.ip,
                    "method": scored.entry.method,
                    "path": scored.entry.path,
                    "query": redact_query(scored.entry.query_string),
                    "status": scored.entry.status_code,
                    "referer": redact_url(scored.entry.referer),
                    "user_agent": scored.entry.user_agent,
                }
            },
        )

        if severity not in ("HIGH", "MEDIUM"):
            await self._sampler.offer(scored)
            return
        if scored.rule_result.behavioral and await self._is_repeat(scored, severity):
            await self._count_unstored(scored)
            return

        try:
            await self._publish_alert(scored, severity)
        finally:
            await self._store_soon(scored)

    async def _is_repeat(self, scored: ScoredRequest, severity: str) -> bool:
        """
        Whether every matched rule already alerted for this client,
        severity, and time window
        """
        window = int(
            scored.entry.timestamp.timestamp()
        ) // BEHAVIOR_ALERT_WINDOW_SECONDS
        marks = self._redis.pipeline()
        for rule in scored.rule_result.matched_rules:
            marks.set(
                f"ip:{scored.entry.ip}:alerted:{rule}:{severity}:{window}",
                1,
                nx = True,
                ex = BEHAVIOR_ALERT_WINDOW_SECONDS,
            )
        try:
            with self._redis_breaker.guard():
                return not any(await marks.execute())
        except RedisError:
            if self._throttle.allows("repeats"):
                logger.warning("Redis unavailable, repeated alerts are not suppressed")
            return False

    async def _count_unstored(self, scored: ScoredRequest) -> None:
        """
        Have the statistics count a threat that is not in the database, if they
        can
        """
        with suppress(RedisError, OverflowError), self._redis_breaker.guard():
            await count_unstored(self._redis, scored.entry.timestamp)

    async def _store_soon(self, scored: ScoredRequest) -> None:
        """
        Put the event behind the ones that wait for PostgreSQL, or count it if
        an outage leaves no place there
        """
        while len(self._waiting) >= MAX_WAITING_EVENTS and not self._is_away:
            self._has_moved.clear()
            await self._has_moved.wait()
        if len(self._waiting) >= MAX_WAITING_EVENTS:
            await self._count_unstored(scored)
            raise DatabaseUnavailableError

        self._waiting.append(scored)
        if self._storing is None or self._storing.done():
            self._storing = asyncio.create_task(self._store_in_turn())

    async def _store_in_turn(self) -> None:
        """
        Store the events that wait, and try again until PostgreSQL is back or
        the backend stops
        """
        while self._waiting:
            try:
                await self._store_waiting()
            except DatabaseOutageError:
                self._is_away = True
                self._has_moved.set()
                if self._is_stopping.is_set():
                    return
                with suppress(TimeoutError):
                    async with asyncio.timeout(DATABASE_RETRY_SECONDS):
                        await self._is_stopping.wait()

    async def _store_waiting(self) -> None:
        """
        Store the events that wait, the oldest first
        """
        while self._waiting:
            is_refused = False
            try:
                with suppress(IntegrityError):
                    await self._store_event(self._waiting[0])
            except DatabaseOutageError:
                raise
            except Exception:
                is_refused = True
                self.store_errors += 1
                if self._throttle.allows("refused"):
                    logger.exception(
                        "PostgreSQL refused a threat (%d so far)",
                        self.store_errors,
                    )
            scored = self._waiting.popleft()
            self._is_away = False
            self._has_moved.set()
            if is_refused:
                await self._count_unstored(scored)

    async def _store_event(self, scored: ScoredRequest) -> None:
        """
        Persist the scored request as a threat event
        in PostgreSQL
        """
        async with self._session_factory() as session:
            await create_threat_event(session, scored)
            await session.commit()

    async def _publish_alert(
        self,
        scored: ScoredRequest,
        severity: str,
    ) -> None:
        """
        Publish a real-time alert to the Redis pub/sub
        channel
        """
        alert = WebSocketAlert(
            timestamp = scored.entry.timestamp,
            source_ip = scored.entry.ip,
            request_method = scored.entry.method,
            request_path = scored.entry.path,
            query_string = redact_query(scored.entry.query_string),
            threat_score = scored.final_score,
            severity = severity,
            component_scores = {
                **scored.rule_result.component_scores,
                **(scored.ml_scores or {}),
            },
        )
        with self._redis_breaker.guard():
            await self._redis.publish(ALERTS_CHANNEL, alert.model_dump_json())
