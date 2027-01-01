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

import pymongo

from app.config import settings
from app.core.streaming import publish_event
from app.engine.normalizer import normalize
from app.engine.severity import classify
from app.models.LogEvent import STREAM_FIELDS, LogEvent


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
    if not publish_event(settings.LOG_STREAM_KEY, event.summary()):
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
    with pymongo.timeout(settings.MONGO_QUERY_SECONDS):
        for event in waiting.only(*STREAM_FIELDS).limit(settings.STREAM_CATCH_UP_COUNT):
            if not publish_event(settings.LOG_STREAM_KEY, event.summary()):
                break
            event.update(unset__is_waiting = True)
            published += 1
    return published
