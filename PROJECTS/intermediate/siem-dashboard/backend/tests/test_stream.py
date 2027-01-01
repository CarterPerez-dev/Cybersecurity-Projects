"""
©AngelaMos | 2026
test_stream.py

Tests for the live stream that a browser follows

The frames fixture opens the log stream and hands out one event at a
time. The tests publish where a stream could lose an event: right after
it was opened, between two polls, and just before a read that fails.

Tests:
  Session - no stream without one, and no stream that lasts forever
  Start - answers at once, and sends only what happens from then on
  Reconnect - continues after the last event seen, ignores a made-up ID
  Losses - none between two polls or after a Redis outage

Connects to:
  streaming.py - publish_event, and stream_response behind the endpoint
  config.py - SSE_MAX_SECONDS, SSE_ERROR_BACKOFF_SECONDS
"""

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.config import settings
from app.core import streaming
from app.core.streaming import publish_event


@pytest.fixture
def frames(client, analyst) -> Callable[..., Iterator[dict[str, Any]]]:
    """
    Open the log stream and yield each event in it
    """
    def _frames(**headers: str) -> Iterator[dict[str, Any]]:
        response = client.get("/v1/logs/stream", headers = analyst | headers)
        assert response.mimetype == "text/event-stream"

        def parse() -> Iterator[dict[str, Any]]:
            for chunk in response.response:
                text = chunk.decode()
                if text.startswith(":"):
                    continue
                frame = dict(line.split(": ", 1) for line in text.strip().split("\n"))
                yield {**json.loads(frame["data"]), "frame_id": frame["id"]}

        return parse()

    return _frames


def publish(number: int) -> None:
    publish_event(settings.LOG_STREAM_KEY, {"number": number})


def test_a_stream_needs_a_session(client) -> None:
    assert client.get("/v1/logs/stream").status_code == 401
    assert client.get("/v1/alerts/stream").status_code == 401


def test_a_stream_answers_before_anything_happens(client, analyst, monkeypatch) -> None:
    polls = []
    monkeypatch.setattr(
        streaming.get_redis(),
        "xread",
        lambda *_args, **options: polls.append(options),
    )
    response = client.get("/v1/logs/stream", headers = analyst)
    assert next(iter(response.response)).startswith(b":")
    assert polls == []


def test_a_stream_starts_with_what_happens_after_it_was_opened(frames) -> None:
    publish(1)
    stream = frames()
    publish(2)
    assert next(stream)["number"] == 2


def test_nothing_is_lost_between_two_polls(frames, monkeypatch) -> None:
    stream = frames()
    read = streaming.get_redis().xread
    polls = 0

    def publish_after_an_idle_poll(*args: Any, **kwargs: Any) -> Any:
        nonlocal polls
        polls += 1
        found = read(*args, **kwargs)
        if polls == 1:
            publish(1)
        return found

    monkeypatch.setattr(streaming.get_redis(), "xread", publish_after_an_idle_poll)
    assert next(stream)["number"] == 1


def test_a_client_that_reconnects_continues_where_it_was(frames) -> None:
    stream = frames()
    publish(1)
    seen = next(stream)["frame_id"]
    publish(2)
    publish(3)

    resumed = frames(**{"Last-Event-ID": seen})
    assert [next(resumed)["number"], next(resumed)["number"]] == [2, 3]


def test_a_made_up_position_is_ignored(frames) -> None:
    stream = frames(**{"Last-Event-ID": "everything"})
    publish(1)
    assert next(stream)["number"] == 1


def test_a_stream_ends_so_that_the_session_is_checked_again(
    frames,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "SSE_MAX_SECONDS", 0.05)
    assert list(frames()) == []


def test_a_stream_survives_a_redis_outage(frames, monkeypatch) -> None:
    monkeypatch.setattr(settings, "SSE_ERROR_BACKOFF_SECONDS", 0)
    stream = frames()
    publish(1)
    read = streaming.get_redis().xread
    failures = iter([True])

    def fail_once(*args: Any, **kwargs: Any) -> Any:
        if next(failures, False):
            raise RedisConnectionError("gone")
        return read(*args, **kwargs)

    monkeypatch.setattr(streaming.get_redis(), "xread", fail_once)
    assert next(stream)["number"] == 1
