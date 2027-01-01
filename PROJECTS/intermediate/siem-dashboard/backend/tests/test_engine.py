"""
©AngelaMos | 2026
test_engine.py

Tests for the engine, from a stored event to an alert

Events come in through the API or from a bundled playbook, and a real
CorrelationEngine reads them from the stream. A test plays an outage by
replacing the call that would fail, or by leading the application to a
Redis that is not there. No alert may be lost or repeated.

Tests:
  Detection - failed logins, every bundled playbook, any field of a source
  Default rules - deleted ones stay deleted, a half-done setup is finished
  Broken rules - neither one of them nor its alert stops the others
  Alerts - count every event, name the newest, wait for late ones
  Outages - events left unfinished, unpublished, or without their alert
  Log - two lines for an outage, a traceback for what nobody expected
  Start - an engine that is there before MongoDB waits, and can be stopped
  Pauses - one between two attempts, before the start and in the loop
  Memory - a document that nobody holds any more is gone
  Web process - starts no detection and plays no scenario

Connects to:
  Base.py - the documents of all models
  correlation.py - runs CorrelationEngine
  cli.py - runs the command of the engine process
  pipeline.py - calls store_event and publish_waiting_events
  defaults.py - calls install_default_rules
"""

import gc
import signal
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, UTC
from typing import Any

import pytest
import yaml
from mongoengine import OperationError
from pymongo.errors import AutoReconnect, NetworkTimeout
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import OutOfMemoryError

from app import cli, create_app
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
from app.models.User import User
from app.scenarios.playbook import Playbook
from tests.conftest import closed_port, logged, redis_at, wait_until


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


def test_a_rule_whose_alert_is_refused_does_not_stop_the_others(
    ingest,
    rule,
    drain,
    capsys,
) -> None:
    CorrelationRule(
        name = "no such severity",
        rule_type = "threshold",
        conditions = rule(threshold = 1).conditions,
        severity = "urgent"
    ).save(validate = False)
    working = CorrelationRule.objects(severity = "high").get()

    fail_logins(ingest, 2)
    drain()

    assert [alert.rule_name for alert in Alert.objects] == [working.name]
    assert streaming.read_unfinished(settings.LOG_STREAM_KEY) == []
    [report] = logged(capsys, "rule_failed")
    assert report["rule_name"] == "no such severity"
    assert "['severity']" in report["exception"]


def test_an_alert_about_a_flood_stays_small(ingest, rule, drain) -> None:
    rule(threshold = 120)
    fail_logins(ingest, 120)
    drain()
    (alert,
     ) = Alert.objects
    assert alert.matched_event_count == 120
    newest = LogEvent.objects.order_by("id").skip(20)
    assert alert.matched_event_ids == [event.id for event in newest]


@pytest.mark.parametrize(
    "failure",
    [
        AutoReconnect("no primary"),
        NetworkTimeout("timed out"),
        OperationError("no space left on device"),
    ],
    ids = ["gone",
           "too slow",
           "full"],
)
def test_an_alert_that_could_not_be_stored_is_raised_again(
    failure: Exception,
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 2)
    create = Alert.create_from_rule
    attempts = []

    def fail_once(**details):
        attempts.append(details)
        if len(attempts) == 1:
            raise failure
        return create(**details)

    monkeypatch.setattr(correlation.Alert, "create_from_rule", fail_once)
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0)
    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)

    (alert,
     ) = Alert.objects
    assert alert.matched_event_count == 2


def test_an_engine_that_has_run_for_a_day_still_waits_for_a_late_event(
    ingest,
    rule,
    drain,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 3, window_seconds = 60)
    engine = CorrelationEngine(threading.Event())
    start = datetime.now(UTC) - timedelta(hours = 1)

    def probe(second: int) -> None:
        ingest(
            source_type = "auth",
            event_type = "login_failure",
            source_ip = ATTACKER,
            timestamp = (start + timedelta(seconds = second)).isoformat(),
        )
        drain(engine)

    probe(0)
    probe(20)
    a_day_later = time.monotonic() + 86_400
    with monkeypatch.context() as tomorrow:
        tomorrow.setattr(correlation.time, "monotonic", lambda: a_day_later)
        engine._sweep()
        probe(40)
    assert Alert.objects.count() == 1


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


def refuse(*_: Any, **__: Any) -> None:
    """
    Stand in for a call to a stream that is down
    """
    raise RedisConnectionError("gone")


def have_no_memory(*_: Any, **__: Any) -> None:
    """
    Stand in for a call to a stream that is full
    """
    raise OutOfMemoryError("command not allowed when used memory > 'maxmemory'")


def test_events_an_engine_left_unfinished_are_picked_up_again(ingest, rule) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 2)
    streaming.ensure_consumer_group(settings.LOG_STREAM_KEY)
    assert len(streaming.read_new(settings.LOG_STREAM_KEY)) == 2

    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)
        wait_until(lambda: not streaming.read_unfinished(settings.LOG_STREAM_KEY))


@pytest.mark.parametrize("problem", [refuse, have_no_memory], ids = ["gone", "full"])
def test_events_the_stream_did_not_take_are_accepted_and_evaluated_later(
    problem: Callable[...,
                      None],
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    with monkeypatch.context() as outage:
        outage.setattr(get_redis(), "xadd", problem)
        fail_logins(ingest, 2)
    assert LogEvent.objects.count() == 2
    assert get_redis().xlen(settings.LOG_STREAM_KEY) == 0

    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)
    assert LogEvent.objects(is_waiting = True).count() == 0
    assert get_redis().xlen(settings.LOG_STREAM_KEY) == 2


def test_a_stream_that_takes_nothing_is_two_lines_in_the_log_however_much_there_is(
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    rule(threshold = 1)
    fail_logins(ingest, 1)
    with monkeypatch.context() as outage:
        outage.setattr(get_redis(), "xadd", refuse)
        fail_logins(ingest, 2)
        with running_engine():
            wait_until(lambda: Alert.objects.count() == 1)
    begin, alert = logged(capsys)
    assert (begin["event"], begin["level"]) == ("publishing_interrupted", "warning")
    assert begin["error"] == "gone"
    assert alert["event"] == "alert_generated"

    with running_engine():
        wait_until(lambda: LogEvent.objects(is_waiting = True).count() == 0)
    end, caught_up, *_ = logged(capsys)
    assert (end["event"], end["level"]) == ("publishing_resumed", "info")
    assert (caught_up["event"], caught_up["count"]) == ("waiting_events_published", 2)


def test_detection_goes_on_as_soon_as_redis_is_back(
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0.01)
    rule(threshold = 1, group_by = "hostname")

    def fail_login_on(hostname: str) -> None:
        ingest(source_type = "auth", event_type = "login_failure", hostname = hostname)

    with running_engine():
        fail_login_on("before")
        wait_until(lambda: Alert.objects.count() == 1)
        with redis_at(closed_port()):
            fail_login_on("meanwhile")
            wait_until(lambda: bool(logged(capsys, "correlation_interrupted")))
        wait_until(lambda: Alert.objects.count() == 2)
    assert {alert.group_value for alert in Alert.objects} == {"before", "meanwhile"}


@pytest.fixture
def failing_engine(monkeypatch: pytest.MonkeyPatch) -> Callable[[Exception], None]:
    """
    Run an engine that fails five times and then works again
    """
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0)

    def _failing_engine(problem: Exception) -> None:
        attempts = []

        def process(_: CorrelationEngine, messages: list[Any]) -> None:
            attempts.append(messages)
            if len(attempts) <= 5:
                raise problem

        monkeypatch.setattr(CorrelationEngine, "process", process)
        with running_engine():
            wait_until(lambda: len(attempts) > 7)

    return _failing_engine


@pytest.mark.parametrize(
    "problem",
    [
        RedisConnectionError("Redis is away"),
        AutoReconnect("no primary"),
        OperationError("no space left on device"),
    ],
    ids = ["redis",
           "mongodb",
           "full"],
)
def test_an_outage_is_two_lines_in_the_log_however_often_the_engine_tries(
    problem: Exception,
    failing_engine,
    capsys,
) -> None:
    failing_engine(problem)
    begin, end = logged(capsys)
    assert (begin["event"], begin["level"]) == ("correlation_interrupted", "warning")
    assert begin["error"] == str(problem)
    assert (end["event"], end["level"]) == ("correlation_resumed", "info")


def test_a_failure_nobody_expected_comes_with_its_traceback(
    failing_engine,
    capsys,
) -> None:
    failing_engine(ZeroDivisionError("a mistake in the code"))
    reports = logged(capsys)
    assert [report["event"] for report in reports] == ["correlation_engine_error"] * 5
    assert all("a mistake in the code" in report["exception"] for report in reports)


@pytest.mark.parametrize(
    ("problem",
     "comes_with_a_traceback"),
    [
        (AutoReconnect("no primary"),
         False),
        (ZeroDivisionError("a mistake in the code"),
         True),
    ],
    ids = ["mongodb",
           "unexpected"],
)
def test_events_nobody_can_publish_do_not_hold_up_the_others(
    problem: Exception,
    comes_with_a_traceback: bool,
    ingest,
    rule,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    def fail() -> None:
        raise problem

    rule(threshold = 1)
    fail_logins(ingest, 1)
    monkeypatch.setattr(correlation, "publish_waiting_events", fail)
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0)

    with running_engine():
        wait_until(lambda: Alert.objects.count() == 1)
    [report] = logged(capsys, "waiting_events_not_published")
    assert str(problem) in str(report)
    assert ("exception" in report) is comes_with_a_traceback


def test_a_long_backlog_is_published_in_portions(
    ingest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "STREAM_CATCH_UP_COUNT", 2)
    with monkeypatch.context() as outage:
        outage.setattr(get_redis(), "xadd", refuse)
        fail_logins(ingest, 3)
    assert [pipeline.publish_waiting_events() for _ in range(3)] == [2, 1, 0]


def test_catching_up_ends_with_the_first_event_that_redis_refuses(
    ingest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    add = get_redis().xadd
    tried = []

    def take_one(*args: Any, **options: Any) -> Any:
        tried.append(args)
        return add(*args, **options) if len(tried) == 1 else refuse()

    with monkeypatch.context() as outage:
        outage.setattr(get_redis(), "xadd", refuse)
        fail_logins(ingest, 4)
        outage.setattr(get_redis(), "xadd", take_one)
        assert pipeline.publish_waiting_events() == 1
    assert len(tried) == 2
    assert LogEvent.objects(is_waiting = True).count() == 3


def test_an_alert_is_stored_once_when_it_cannot_be_published(
    ingest,
    rule,
    drain,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule(threshold = 2)
    fail_logins(ingest, 3)
    monkeypatch.setattr(get_redis(), "xadd", refuse)
    drain()
    assert Alert.objects.count() == 1


@pytest.fixture
def start_engine(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], None]]:
    """
    Run "flask engine run" in the background, and ask it to stop like Docker does
    """
    handlers: dict[int, Callable[..., None]] = {}
    monkeypatch.setattr(signal, "signal", handlers.__setitem__)
    command = threading.Thread(target = cli.run_engine.callback, name = "engine")

    def has_ended() -> bool:
        running = {thread.name for thread in threading.enumerate()}
        return running.isdisjoint({"engine", "scenario-watcher"})

    yield command.start
    handlers[signal.SIGTERM]()
    wait_until(has_ended)


@pytest.mark.parametrize(
    ("owner",
     "step",
     "problem"),
    [
        (cli,
         "install_default_rules",
         AutoReconnect("no primary")),
        (ScenarioRun,
         "stop_abandoned",
         OperationError("no space left on device")),
    ],
    ids = ["gone",
           "full"],
)
def test_an_engine_that_starts_before_mongodb_is_ready_waits_for_it(
    owner: Any,
    step: str,
    problem: Exception,
    start_engine,
    ingest,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    work = getattr(owner, step)
    attempts = []

    def fail_five_times() -> Any:
        attempts.append(step)
        if len(attempts) <= 5:
            raise problem
        return work()

    monkeypatch.setattr(owner, step, fail_five_times)
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 0)
    start_engine()
    ingest(event_type = "privilege_escalation", source_type = "auth", hostname = "web")
    wait_until(lambda: Alert.objects.count() == 1)

    lines = logged(capsys)
    begin, end = (line for line in lines if line["event"].startswith("correlation"))
    assert (begin["event"], begin["level"]) == ("correlation_interrupted", "warning")
    assert begin["error"] == str(problem)
    assert (end["event"], end["level"]) == ("correlation_resumed", "info")
    assert not any("exception" in line for line in lines)
    assert [line["event"] for line in lines].count("engine_started") == 1


def test_an_engine_that_waits_for_mongodb_still_stops_when_it_is_asked_to(
    start_engine,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    def fail() -> None:
        raise AutoReconnect("no primary")

    monkeypatch.setattr(cli, "install_default_rules", fail)
    monkeypatch.setattr(settings, "CORRELATION_ERROR_BACKOFF_SECONDS", 3_600)
    start_engine()
    wait_until(lambda: bool(logged(capsys, "correlation_interrupted")))


class StopAfterThePauses(threading.Event):
    """
    A request to stop that comes with the last pause, and knows how long they were
    """
    def __init__(self, pauses: int) -> None:
        super().__init__()
        self.wanted = pauses
        self.pauses: list[float | None] = []

    def wait(self, timeout: float | None = None) -> bool:
        self.pauses.append(timeout)
        if len(self.pauses) == self.wanted:
            self.set()
        return self.is_set()


@pytest.mark.parametrize(
    ("owner",
     "step",
     "run"),
    [
        (cli,
         "install_default_rules",
         cli._tidy_up),
        (CorrelationEngine,
         "process", lambda stop: CorrelationEngine(stop).run()),
    ],
    ids = ["start",
           "loop"],
)
def test_the_engine_pauses_between_two_attempts(
    owner: Any,
    step: str,
    run: Callable[[threading.Event],
                  None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pauses = 3
    stop = StopAfterThePauses(pauses)
    attempts = []

    def fail(*_: Any) -> None:
        attempts.append(step)
        if len(attempts) > pauses:
            stop.set()
        raise AutoReconnect("no primary")

    monkeypatch.setattr(owner, step, fail)
    run(stop)
    assert stop.pauses == [settings.CORRELATION_ERROR_BACKOFF_SECONDS] * pauses
    assert len(attempts) == pauses


@pytest.mark.parametrize("model", [Alert, CorrelationRule, LogEvent, ScenarioRun, User])
def test_a_document_is_gone_as_soon_as_nobody_holds_it(model: Any) -> None:
    gc.disable()
    try:
        document = model._from_son({"_id": "0" * 24})
        left = weakref.ref(document)
        del document
        assert left() is None
    finally:
        gc.enable()


def test_a_web_process_leaves_detection_and_scenarios_alone() -> None:
    run = ScenarioRun.request("Test", "brute_force_lateral.yml")
    threads = set(threading.enumerate())
    create_app()

    wait_until(lambda: set(threading.enumerate()) <= threads)
    run.reload()
    assert run.status == RunStatus.RUNNING
    assert not run.claimed
