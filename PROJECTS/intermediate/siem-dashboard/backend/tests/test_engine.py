"""
©AngelaMos | 2026
test_engine.py

Tests for the engine, from a stored event to an alert

Events come in through the API or from a bundled playbook, and a real
CorrelationEngine reads them from the stream. A test plays an outage by
replacing the call that would fail. No alert may be lost or repeated.

Tests:
  Detection - failed logins, every bundled playbook, any field of a source
  Default rules - deleted ones stay deleted, a half-done setup is finished
  Broken rules - one of them does not stop the others
  Outages - events left unfinished, unpublished, or without their alert
  Web process - starts no detection and plays no scenario

Connects to:
  correlation.py - runs CorrelationEngine
  pipeline.py - calls store_event and publish_waiting_events
  defaults.py - calls install_default_rules
"""

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
import yaml
from pymongo.errors import AutoReconnect
from redis.exceptions import ConnectionError as RedisConnectionError

from app import create_app
from app.config import settings
from app.core import streaming
from app.engine import correlation, pipeline
from app.engine.correlation import CorrelationEngine
from app.engine.defaults import DEFAULT_RULES, install_default_rules
from app.engine.pipeline import store_event
from app.extensions import get_redis
from app.models.Alert import Alert
from app.models.CorrelationRule import CorrelationRule
from app.models.LogEvent import LogEvent
from app.models.ScenarioRun import RunStatus, ScenarioRun
from app.scenarios.playbook import Playbook
from tests.conftest import wait_until


ATTACKER = "203.0.113.9"


def fail_logins(ingest, count: int) -> None:
    for _ in range(count):
        ingest(source_type = "auth", event_type = "login_failure", source_ip = ATTACKER)


def test_failed_logins_become_an_alert(client, analyst, ingest, rule, drain) -> None:
    rule(threshold = 5)
    fail_logins(ingest, 4)
    drain()
    assert Alert.objects.count() == 0

    engine = CorrelationEngine(threading.Event())
    fail_logins(ingest, 1)
    drain(engine)
    assert Alert.objects.count() == 0, "a new engine starts with empty windows"
    fail_logins(ingest, 4)
    drain(engine)

    (alert,
     ) = client.get(
         "/v1/alerts",
         headers = analyst
     ).get_json()["items"]
    assert alert["group_value"] == ATTACKER
    assert alert["matched_event_count"] == 5


@pytest.mark.parametrize(
    ("filename",
     "expected"),
    [
        (
            "brute_force_lateral.yml",
            {"Brute force login",
             "Successful login after brute force"},
        ),
        ("data_exfiltration.yml",
         {"DNS tunneling",
          "Internal port scan"}),
        ("phishing_c2.yml",
         {"Repeated command and control traffic"}),
        ("privilege_escalation.yml",
         {"Privilege escalation"}),
    ],
)
def test_the_bundled_rules_detect_every_bundled_attack(
    filename: str,
    expected: set[str],
    drain,
) -> None:
    assert install_default_rules()
    for event in Playbook.find(filename).events:
        store_event(event.as_raw())
    drain()
    assert {alert.rule_name for alert in Alert.objects} == expected


def test_a_deleted_default_rule_stays_deleted() -> None:
    install_default_rules()
    CorrelationRule.objects(name = "DNS tunneling").delete()
    remaining = CorrelationRule.objects.count()

    assert not install_default_rules()
    assert CorrelationRule.objects.count() == remaining


def test_an_interrupted_installation_is_finished_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    save = CorrelationRule.save
    saved = []

    def stop_at_the_third(rule: CorrelationRule) -> None:
        if len(saved) == 2:
            raise AutoReconnect("no primary")
        saved.append(save(rule))

    with monkeypatch.context() as interruption:
        interruption.setattr(CorrelationRule, "save", stop_at_the_third)
        with pytest.raises(AutoReconnect):
            install_default_rules()

    assert install_default_rules()
    bundled = yaml.safe_load(DEFAULT_RULES.read_text())
    assert {rule.name
            for rule in CorrelationRule.objects} == {rule["name"]
                                                     for rule in bundled}


def test_a_rule_can_use_any_field_a_source_sends(ingest, rule, drain) -> None:
    rule(
        "aggregation",
        threshold = 2,
        event_filter = {"query_type": "TXT"},
        aggregation = "count_distinct",
        aggregation_field = "query",
        group_by = "sensor",
    )
    for name in ("a.example", "b.example"):
        ingest(source_type = "dns", query_type = "TXT", query = name, sensor = "dc1")
    drain()
    assert [alert.group_value for alert in Alert.objects] == ["dc1"]


def test_one_broken_rule_does_not_stop_the_others(ingest, rule, drain) -> None:
    rule(threshold = "many")
    rule("sequence", steps = [{"event_filter": {"$ref": "users", "$id": "1"}}] * 2)
    CorrelationRule(
        name = "no conditions",
        rule_type = "threshold",
        conditions = {
            "anything": 1
        },
        severity = "low"
    ).save()
    working = rule(threshold = 1)

    fail_logins(ingest, 1)
    drain()
    assert [alert.rule_name for alert in Alert.objects] == [working.name]


def test_an_alert_that_could_not_be_stored_is_raised_again(
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 2)
    stop = threading.Event()
    create = Alert.create_from_rule
    attempts = []

    def fail_once(**details):
        attempts.append(details)
        if len(attempts) == 1:
            raise AutoReconnect("no primary")
        stop.set()
        return create(**details)

    monkeypatch.setattr(correlation.Alert, "create_from_rule", fail_once)
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0)
    CorrelationEngine(stop).run()

    (alert,
     ) = Alert.objects
    assert alert.matched_event_count == 2


@contextmanager
def running_engine() -> Iterator[None]:
    """
    Run an engine in the background for as long as the block lasts
    """
    stop = threading.Event()
    engine = threading.Thread(target = CorrelationEngine(stop).run)
    engine.start()
    try:
        yield
    finally:
        stop.set()
        engine.join()


def refuse(*_: Any) -> None:
    """
    Stand in for a call to a stream that is down
    """
    raise RedisConnectionError("gone")


def test_events_an_engine_left_unfinished_are_picked_up_again(ingest, rule) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 2)
    streaming.ensure_consumer_group(settings.LOG_STREAM_KEY)
    assert len(streaming.read_new(settings.LOG_STREAM_KEY)) == 2

    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)
        wait_until(lambda: not streaming.read_unfinished(settings.LOG_STREAM_KEY))


def test_events_stored_while_the_stream_was_down_are_still_evaluated(
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    with monkeypatch.context() as outage:
        outage.setattr(pipeline, "publish_event", refuse)
        fail_logins(ingest, 2)
    assert LogEvent.objects.count() == 2
    assert get_redis().xlen(settings.LOG_STREAM_KEY) == 0

    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)
    assert LogEvent.objects(is_waiting = True).count() == 0
    assert get_redis().xlen(settings.LOG_STREAM_KEY) == 2


def test_a_long_backlog_is_published_in_portions(
    ingest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "STREAM_CATCH_UP_COUNT", 2)
    with monkeypatch.context() as outage:
        outage.setattr(pipeline, "publish_event", refuse)
        fail_logins(ingest, 3)
    assert [pipeline.publish_waiting_events() for _ in range(3)] == [2, 1, 0]


def test_an_alert_is_stored_once_when_it_cannot_be_published(
    ingest,
    rule,
    drain,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 3)
    monkeypatch.setattr("app.models.Alert.publish_event", refuse)
    drain()
    assert Alert.objects.count() == 1


def test_a_web_process_leaves_detection_and_scenarios_alone() -> None:
    run = ScenarioRun.request("Test", "brute_force_lateral.yml")
    threads = set(threading.enumerate())
    create_app()

    run.reload()
    assert run.status == RunStatus.RUNNING
    assert not run.claimed
    assert set(threading.enumerate()) == threads
