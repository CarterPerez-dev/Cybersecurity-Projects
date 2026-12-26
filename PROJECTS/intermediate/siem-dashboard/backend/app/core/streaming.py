"""
©AngelaMos | 2026
streaming.py

Redis Streams utilities for event publishing and SSE delivery

Provides publish_event (XADD), ensure_consumer_group (XGROUP CREATE),
read_new and read_unfinished (XREADGROUP), ack_message (XACK), and
stream_response (XREAD tail as SSE). The correlation engine uses the
consumer group functions; the SSE endpoints use stream_response to
push real-time updates to the browser.

Key exports:
  publish_event - write an event dict to a Redis Stream
  ensure_consumer_group - create a consumer group if absent
  read_new - wait for messages nobody has received yet
  read_unfinished - messages this consumer received and never acknowledged
  ack_message - acknowledge a processed message
  stream_response - HTTP response that tails a stream as SSE

Connects to:
  extensions.py - calls get_redis
  config.py - reads STREAM_*, SSE_*, CONSUMER_* settings
  models/Alert.py - calls publish_event on alert creation
  engine/correlation.py - consumer group functions
  engine/pipeline.py - calls publish_event for every stored log event
  controllers/alert_ctrl.py, controllers/log_ctrl.py - call stream_response
"""

import json
import re
import time
from collections.abc import Generator
from typing import Any

import structlog
from flask import Response, request
from redis.exceptions import RedisError, ResponseError

from app.config import settings
from app.extensions import get_redis


logger = structlog.get_logger()

PAYLOAD = "payload"
STREAM_START = "0-0"
MESSAGE_ID = re.compile(r"\d+-\d+")
GROUP_EXISTS = "BUSYGROUP"

StreamMessage = tuple[str, dict[str, Any]]


def publish_event(stream_key: str, data: dict[str, Any]) -> str:
    """
    Publish a JSON event to a Redis Stream via XADD
    """
    return get_redis().xadd(  # type: ignore[no-any-return]
        stream_key,
        {PAYLOAD: json.dumps(data)},
        maxlen = settings.STREAM_MAXLEN,
        approximate = True,
    )


def ensure_consumer_group(stream_key: str) -> None:
    """
    Create the consumer group on a stream if it does not already exist
    """
    try:
        get_redis().xgroup_create(
            stream_key,
            settings.CONSUMER_GROUP,
            id = STREAM_START,
            mkstream = True,
        )
    except ResponseError as exc:
        if GROUP_EXISTS not in str(exc):
            raise


def read_new(stream_key: str) -> list[StreamMessage]:
    """
    Wait for messages that no consumer in the group has received yet
    """
    return _read_group(stream_key, ">", block = settings.STREAM_BLOCK_MS)


def read_unfinished(stream_key: str) -> list[StreamMessage]:
    """
    Messages handed to this consumer that it never acknowledged

    They are left over when the engine stopped or failed halfway, and
    Redis only delivers them again to a consumer that asks for them
    """
    return _read_group(stream_key, STREAM_START, block = None)


def _read_group(
    stream_key: str,
    start: str,
    block: int | None,
) -> list[StreamMessage]:
    """
    Read one batch for this consumer via XREADGROUP
    """
    results = get_redis().xreadgroup(
        settings.CONSUMER_GROUP,
        settings.CONSUMER_NAME,
        {stream_key: start},
        count = settings.STREAM_READ_COUNT,
        block = block,
    )
    return [
        (message_id,
         json.loads((fields or {}).get(PAYLOAD,
                                       "{}")))
        for _stream, entries in results or []
        for message_id, fields in entries
    ]


def ack_message(stream_key: str, message_id: str) -> None:
    """
    Acknowledge a processed message in the consumer group
    """
    get_redis().xack(  # type: ignore[no-untyped-call]
        stream_key,
        settings.CONSUMER_GROUP,
        message_id,
    )


def stream_response(stream_key: str, event_type: str) -> Response:
    """
    Tail a Redis Stream to the browser as Server-Sent Events

    A client that reconnects names the last event it saw and continues
    right after it. The starting point is looked up before the response
    begins, so nothing published in between is skipped
    """
    last_seen = request.headers.get("Last-Event-ID", "")
    start = last_seen if MESSAGE_ID.fullmatch(last_seen) else _latest_id(stream_key)
    return Response(
        _tail(stream_key,
              event_type,
              start),
        mimetype = "text/event-stream",
        headers = {
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


def _latest_id(stream_key: str) -> str:
    """
    ID of the newest message, or the start of an empty stream
    """
    newest = get_redis().xrevrange(stream_key, count = 1)
    return newest[0][0] if newest else STREAM_START


def _tail(
    stream_key: str,
    event_type: str,
    last_id: str,
) -> Generator[str]:
    """
    Yield SSE frames until the connection reaches its maximum age

    The browser reconnects by itself, which is when a session that has
    expired or was deactivated in the meantime gets turned away. The
    first frame says nothing, but the headers are sent with it, and the
    browser takes the stream for connected once it has those
    """
    yield ": connected\n\n"
    deadline = time.monotonic() + settings.SSE_MAX_SECONDS
    while time.monotonic() < deadline:
        try:
            results = get_redis().xread(
                {stream_key: last_id},
                count = settings.SSE_READ_COUNT,
                block = settings.SSE_BLOCK_MS,
            )
        except RedisError:
            logger.exception("sse_read_failed", stream = stream_key)
            time.sleep(settings.SSE_ERROR_BACKOFF_SECONDS)
            results = None

        if not results:
            yield ": keepalive\n\n"
            continue
        for _stream, entries in results:
            for message_id, fields in entries:
                last_id = message_id
                yield (
                    f"id: {message_id}\n"
                    f"event: {event_type}\n"
                    f"data: {fields[PAYLOAD]}\n\n"
                )
