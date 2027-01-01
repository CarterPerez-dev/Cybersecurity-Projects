"""
©AngelaMos | 2026
dispatcher.py

Alert dispatcher routing scored threat events to storage,
Redis pub/sub, and structured logging

AlertDispatcher.dispatch receives a ScoredRequest from the
pipeline, classifies severity via classify_severity, logs
every event with credentials masked, and for MEDIUM+
severity persists to PostgreSQL via create_threat_event and
publishes a WebSocketAlert JSON payload to the ALERTS_CHANNEL
for real-time WebSocket relay. The alert is published even
when the event cannot be stored. Requests below MEDIUM are
offered to the NormalSampler as training data

A request that matched only behavioral rules is one of many:
a scan or a flood makes every request of that client match.
_is_repeat therefore lets one through per client, rule, and
severity in each BEHAVIOR_ALERT_WINDOW_SECONDS, using keys in
Redis. The window follows the timestamps in the log, so a
replayed log raises the same alerts as the live one

Every command to Redis goes through the RedisBreaker that the
pipeline uses as well. During an outage the event is stored,
and what needs Redis is skipped without waiting for it

Connects to:
  core/alerts/__init__ - ALERTS_CHANNEL
  core/detection/
    ensemble           - classify_severity
  core/ingestion/
    pipeline           - ScoredRequest dataclass
  core/log_config      - Throttle for repeated warnings
  core/redaction       - redact_query, redact_url
  core/redis_manager   - RedisBreaker
  schemas/websocket    - WebSocketAlert model
  services/threat_
    service            - create_threat_event
  services/training_
    service            - NormalSampler
"""

import logging

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

from app.core.alerts import ALERTS_CHANNEL
from app.core.detection.ensemble import classify_severity
from app.core.ingestion.pipeline import ScoredRequest
from app.core.log_config import Throttle
from app.core.redaction import redact_query, redact_url
from app.core.redis_manager import RedisBreaker
from app.schemas.websocket import WebSocketAlert
from app.services.threat_service import create_threat_event
from app.services.training_service import NormalSampler


logger = logging.getLogger(__name__)

BEHAVIOR_ALERT_WINDOW_SECONDS = 600


class AlertDispatcher:
    """
    Routes scored threat events to storage, pub/sub,
    and structured logging

    MEDIUM+ severity events are persisted to PostgreSQL
    and published to the Redis alerts channel for
    WebSocket relay. All events are logged to stdout.
    """
    def __init__(
        self,
        redis_client: aioredis.Redis[str],
        session_factory: async_sessionmaker[AsyncSession],
        redis_breaker: RedisBreaker | None = None,
    ) -> None:
        self._redis = redis_client
        self._redis_breaker = redis_breaker or RedisBreaker()
        self._session_factory = session_factory
        self._sampler = NormalSampler(redis_client, self._redis_breaker)
        self._throttle = Throttle()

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
            return

        try:
            await self._store_event(scored)
        finally:
            await self._publish_alert(scored, severity)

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
