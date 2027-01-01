"""
©AngelaMos | 2026
test_stream.py

Tests for the live stream that a browser follows

The frames fixture opens the log stream and hands out one event at a
time. The tests publish where a stream could lose an event: right after
it was opened, between two polls, and around an outage of Redis.

Tests:
  Session - no stream without one, and no stream that lasts forever
  Start - answers at once, and sends only what happens from then on
  Reconnect - continues after the last event seen, ignores a made-up ID
  Losses - none between two polls, and an outage does not stay hidden
  Memory - two full streams fit into the Redis of the Compose files

Connects to:
  streaming.py - publish_event, and stream_response behind the endpoint
  config.py - SSE_MAX_SECONDS, STREAM_MAXLEN
  compose.yml, dev.compose.yml - the memory limit and policy of Redis
"""

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from redis.exceptions import ConnectionError as RedisConnectionError

from app.config import settings
from app.core import streaming
from app.core.streaming import publish_event
from app.extensions import get_redis
from app.models.CorrelationRule import CorrelationRule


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


def test_an_outage_of_redis_ends_the_stream_and_loses_nothing(
    client,
    analyst,
    frames,
    monkeypatch,
) -> None:
    stream = frames()
    publish(1)
    seen = next(stream)["frame_id"]
    asked = []

    def refuse(*args: Any, **_: Any) -> None:
        asked.append(args)
        raise RedisConnectionError("gone")

    with monkeypatch.context() as outage:
        for command in ("xread", "xrevrange"):
            outage.setattr(streaming.get_redis(), command, refuse)
        assert list(stream) == []
        assert len(asked) == 1

        for position in ({}, {"Last-Event-ID": seen}):
            refused = client.get("/v1/logs/stream", headers = analyst | position)
            assert refused.status_code == 503
            assert refused.get_json()["message"] == "Live updates are not available"

    publish(2)
    assert next(frames(**{"Last-Event-ID": seen}))["number"] == 2


def newest_message(stream_key: str) -> dict[str, str]:
    """
    Return the last entry of a stream as Redis stores it
    """
    [(_, fields)] = get_redis().xrevrange(stream_key, count = 1)
    return fields


@pytest.fixture(params = ["\x01", "\U0001f600"], ids = ["escaped", "wide"])
def longest_messages(request, ingest, drain) -> tuple[str, str]:
    """
    Put one message on each stream that is as long as a source can make it
    """
    long_text = request.param * 1_100
    short = dict.fromkeys(
        ("event_type",
         "source_ip",
         "dest_ip",
         "hostname",
         "username"),
        long_text[: 256],
    )
    CorrelationRule(
        name = long_text[: 100],
        rule_type = "threshold",
        severity = "critical",
        conditions = {
            "event_filter": {},
            "threshold": 1,
            "window_seconds": 60,
            "group_by": "label"
        },
    ).save()
    ingest(source_type = "firewall", label = long_text, **short)
    drain()
    return settings.LOG_STREAM_KEY, settings.ALERT_STREAM_KEY


def redis_in(compose_file: str) -> tuple[int, dict[str, Any]]:
    """
    Return the memory limit a Compose file gives Redis, and its service
    """
    compose = Path(__file__).parents[2] / compose_file
    if not compose.exists():
        pytest.skip("only the backend is mounted here")
    service = yaml.safe_load(compose.read_text())["services"]["redis"]
    [megabytes] = re.findall(r"--maxmemory (\d+)mb", service["command"])
    return int(megabytes) * 2**20, service


def test_both_streams_fit_into_redis_when_they_are_full(longest_messages) -> None:
    redis = get_redis()
    used = 0
    for stream_key in longest_messages:
        message = newest_message(stream_key)
        for _ in range(settings.STREAM_MAXLEN // 500 + 1):
            with redis.pipeline(transaction = False) as portion:
                for _ in range(500):
                    portion.xadd(
                        stream_key,
                        message,
                        maxlen = settings.STREAM_MAXLEN,
                        approximate = True,
                    )
                portion.execute()
        used += redis.memory_usage(stream_key, samples = 0)

    for compose_file in ("compose.yml", "dev.compose.yml"):
        limit, _ = redis_in(compose_file)
        assert used < 0.75 * limit, compose_file


def test_a_full_redis_gives_up_counters_and_never_a_stream(client) -> None:
    for compose_file in ("compose.yml", "dev.compose.yml"):
        limit, service = redis_in(compose_file)
        assert "--maxmemory-policy volatile-ttl" in service["command"]

    client.post("/v1/logs/ingest", json = {"source_type": "auth"})
    redis = get_redis()
    has_an_end = {key: redis.ttl(key) >= 0 for key in redis.scan_iter()}
    assert has_an_end.pop(settings.LOG_STREAM_KEY) is False
    assert has_an_end
    assert all(has_an_end.values())

    limit, service = redis_in("compose.yml")
    container = service["deploy"]["resources"]["limits"]["memory"]
    assert 2 * limit <= int(container.removesuffix("M")) * 2**20


def test_a_message_keeps_what_an_ordinary_event_says(ingest) -> None:
    stored = ingest(
        source_type = "auth",
        event_type = "login_failure",
        source_ip = "2001:db8:85a3:8d3:1319:8a2e:370:7348",
        username = "j\u00f6rg@example.com",
    )
    message = json.loads(newest_message(settings.LOG_STREAM_KEY)["payload"])
    assert message["id"] == stored["id"]
    for field in ("timestamp", "event_type", "source_ip", "username", "severity"):
        assert message[field] == stored[field]
