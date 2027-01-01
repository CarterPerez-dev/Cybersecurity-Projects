"""
©AngelaMos | 2026
log_ctrl.py

Business logic for log event operations

Handles paginated listing, single event lookup, log ingestion,
substring search, the SSE log stream, and forensic pivot queries by
IP, username, or hostname.

Key exports:
  list_logs, get_log, ingest_log, search_logs, stream_logs, pivot

Connects to:
  models/LogEvent.py - queries
  engine/pipeline.py - calls store_event
  core/streaming.py - calls stream_response
  config.py - reads LOG_STREAM_KEY
  routes/logs.py - called from route handlers
"""

from typing import Any

from bson.errors import InvalidDocument
from flask import Response, g
from mongoengine import ValidationError as MongoValidationError

from app.config import settings
from app.core.errors import ValidationError
from app.core.streaming import stream_response
from app.engine.pipeline import store_event
from app.models.LogEvent import LogEvent


def list_logs() -> dict[str, Any]:
    """
    Return paginated and filtered log events
    """
    params = g.validated
    filters = {}
    if params.source_type:
        filters["source_type"] = params.source_type
    if params.severity:
        filters["severity"] = params.severity
    if params.source_ip:
        filters["source_ip"] = params.source_ip
    if params.event_type:
        filters["event_type"] = params.event_type

    qs = LogEvent.objects(**filters).order_by("-timestamp")
    return LogEvent.paginate(
        queryset = qs,
        page = params.page,
        per_page = params.per_page,
    )


def get_log(log_id: str) -> LogEvent:
    """
    Return a single log event by ID
    """
    return LogEvent.get_by_id(log_id)


def ingest_log() -> LogEvent:
    """
    Take one raw event into the pipeline
    """
    try:
        return store_event(g.validated.model_dump(exclude_none = True))
    except (MongoValidationError, InvalidDocument, OverflowError) as exc:
        raise ValidationError(f"This event cannot be stored: {exc}") from exc


def search_logs() -> dict[str, Any]:
    """
    Substring search across log events
    """
    params = g.validated
    return LogEvent.search(
        query = params.q,
        page = params.page,
        per_page = params.per_page,
    )


def stream_logs() -> Response:
    """
    SSE endpoint that tails the log Redis Stream
    """
    return stream_response(settings.LOG_STREAM_KEY, event_type = "log")


def pivot() -> dict[str, Any]:
    """
    Forensic pivot by IP, username, hostname, or several of them
    """
    params = g.validated
    return LogEvent.pivot(params.page, params.per_page, **params.shared())
