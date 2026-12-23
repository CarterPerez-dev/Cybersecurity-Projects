"""
©AngelaMos | 2026
pipeline.py

The path every log event takes into the system

Both the ingest endpoint and scenario playback hand their raw events
to store_event, so an event from a playbook is treated exactly like
one from a real source.

Key exports:
  store_event - normalize, classify, persist, and publish one event
  publish_waiting_events - publish events the stream could not take before

Connects to:
  engine/normalizer.py - calls normalize
  engine/severity.py - calls classify
  models/LogEvent.py - creates the document
  core/streaming.py - calls publish_event
  controllers/log_ctrl.py, scenarios/runner.py - call store_event
  engine/correlation.py - calls publish_waiting_events
"""

from typing import Any

import structlog
from redis.exceptions import RedisError

from app.config import settings
from app.core.streaming import publish_event
from app.engine.normalizer import normalize
from app.engine.severity import classify
from app.models.LogEvent import LogEvent


logger = structlog.get_logger()


def store_event(raw: dict[str, Any], scenario_run_id: Any = None) -> LogEvent:
    """
    Normalize, classify, persist, and publish one event

    A persisted event is accepted, whatever the stream does. Reporting a
    failure would make its source send it again and store it twice, so
    it waits for the engine to publish it instead
    """
    fields = normalize(raw)
    event = LogEvent.create_event(
        **fields,
        severity = classify(fields),
        scenario_run_id = scenario_run_id,
    )
    try:
        publish_event(settings.LOG_STREAM_KEY, event.summary())
    except RedisError:
        logger.exception("event_not_published", event_id = str(event.id))
        event.update(is_waiting = True)
    return event


def publish_waiting_events() -> int:
    """
    Publish stored events that the stream could not take, oldest first

    A few at a time, because the stream drops its oldest messages when
    it grows faster than the engine reads
    """
    waiting = LogEvent.objects(is_waiting = True).order_by("timestamp")  # type: ignore[no-untyped-call]
    published = 0
    for event in waiting.limit(settings.STREAM_CATCH_UP_COUNT):
        publish_event(settings.LOG_STREAM_KEY, event.summary())
        event.update(unset__is_waiting = True)
        published += 1
    return published
