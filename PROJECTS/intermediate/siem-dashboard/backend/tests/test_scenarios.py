"""
©AngelaMos | 2026
test_scenarios.py

Tests for playing a scenario and controlling it while it runs

The play fixture runs the real watcher on a made-up playbook whose
delays the test chooses, up to an hour. A stop or a new speed has to
take hold in the middle of such a delay.

Tests:
  Playback - a run plays to its end, pauses, stops, and changes speed
  Conflicts - a finished run can no longer be changed
  Endings - shown for a while, with the reason if a run broke
  Log - two lines for an outage, a traceback for what nobody expected
  Playbooks - only the bundled files can be started
  Restart - runs of an earlier engine are closed, requested ones kept

Connects to:
  runner.py - runs watch in a thread
  playbook.py - replaces Playbook.find with the made-up playbook
  ScenarioRun.py - reads and changes the stored runs
"""

import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, UTC
from typing import Any

import pytest
from mongoengine import OperationError
from pymongo.errors import AutoReconnect

from app.config import settings
from app.models.LogEvent import LogEvent
from app.models.ScenarioRun import RunStatus, ScenarioRun
from app.scenarios import runner
from app.scenarios.playbook import Playbook, PlaybookEvent
from app.scenarios.runner import watch
from tests.conftest import logged, wait_until


PLAYBOOK = "brute_force_lateral.yml"
LONG_DELAY = 3600


@pytest.fixture
def play(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., None]]:
    """
    Run the scenario watcher on a playbook with the given delays
    """
    stop = threading.Event()
    watcher = threading.Thread(
        target = watch,
        args = (stop,
                )
    )
    monkeypatch.setattr(settings, "SCENARIO_POLL_SECONDS", 0.01)

    def _play(*delays: float) -> None:
        events = [
            PlaybookEvent(delay,
                          "auth",
                          "login_failure",
                          source_ip = "198.51.100.3") for delay in delays
        ]
        playbook = Playbook("Test", "", [], [], events)
        monkeypatch.setattr(Playbook, "find", lambda _: playbook)
        watcher.start()

    yield _play
    stop.set()
    if watcher.ident is not None:
        watcher.join()
    for thread in threading.enumerate():
        if thread.name.startswith("scenario-"):
            thread.join()


@pytest.fixture
def start(client, analyst) -> Callable[[], str]:
    """
    Start a scenario through the API and return the ID of the run
    """
    def _start() -> str:
        response = client.post(
            "/v1/scenarios/start",
            json = {"filename": PLAYBOOK},
            headers = analyst,
        )
        assert response.status_code == 201, response.text
        assert response.get_json()["status"] == "running"
        return response.get_json()["id"]

    return _start


def status(run_id: str) -> str:
    return ScenarioRun.get_by_id(run_id).status


def test_a_started_scenario_is_played_to_its_end(play, start) -> None:
    play(0, 0, 0)
    run_id = start()
    wait_until(lambda: status(run_id) == RunStatus.COMPLETED)

    assert ScenarioRun.get_by_id(run_id).events_generated == 3
    assert LogEvent.objects(scenario_run_id = run_id).count() == 3


def test_stopping_takes_effect_in_the_middle_of_a_delay(
    play,
    start,
    client,
    analyst,
) -> None:
    play(0, LONG_DELAY)
    run_id = start()
    wait_until(lambda: LogEvent.objects.count() == 1)

    response = client.post(f"/v1/scenarios/{run_id}/stop", headers = analyst)
    assert response.get_json()["status"] == "stopped"
    wait_until(
        lambda: not [t for t in threading.enumerate() if t.name.endswith(run_id)]
    )
    assert status(run_id) == RunStatus.STOPPED


def test_a_new_speed_shortens_the_delay_that_is_running(
    play,
    start,
    client,
    analyst,
) -> None:
    play(0, 60)
    run_id = start()
    wait_until(lambda: LogEvent.objects.count() == 1)
    ScenarioRun.get_by_id(run_id).change(speed = 100_000.0)
    wait_until(lambda: status(run_id) == RunStatus.COMPLETED)


def test_a_paused_scenario_waits_until_it_is_resumed(
    play,
    start,
    client,
    analyst,
) -> None:
    run_id = start()
    client.post(f"/v1/scenarios/{run_id}/pause", headers = analyst)
    play(0)
    wait_until(lambda: ScenarioRun.get_by_id(run_id).claimed)
    time.sleep(0.1)
    assert LogEvent.objects.count() == 0

    client.post(f"/v1/scenarios/{run_id}/resume", headers = analyst)
    wait_until(lambda: status(run_id) == RunStatus.COMPLETED)


@pytest.mark.parametrize("action", ["stop", "pause", "resume"])
def test_changing_a_finished_scenario_is_a_conflict(
    action: str,
    start,
    client,
    analyst,
) -> None:
    run_id = start()
    ScenarioRun.get_by_id(run_id).finish(RunStatus.COMPLETED)

    response = client.post(f"/v1/scenarios/{run_id}/{action}", headers = analyst)
    assert response.status_code == 409
    assert status(run_id) == RunStatus.COMPLETED


@pytest.mark.parametrize(
    ("speed",
     "code"),
    [(-1,
      422),
     (0,
      422),
     (0.09,
      422),
     (0.1,
      200),
     (10,
      200),
     (10.1,
      422)],
)
def test_the_speed_of_a_playback_has_limits(
    speed: float,
    code: int,
    start,
    client,
    analyst,
) -> None:
    answer = client.put(
        f"/v1/scenarios/{start()}/speed",
        json = {"speed": speed},
        headers = analyst,
    )
    assert answer.status_code == code


@pytest.fixture
def shown(client, analyst) -> Callable[[], list[dict[str, Any]]]:
    """
    Ask for the runs that the page shows
    """
    def _shown() -> list[dict[str, Any]]:
        return client.get("/v1/scenarios/running", headers = analyst).get_json()

    return _shown


def test_a_scenario_that_fails_says_why_and_the_next_one_plays(
    play,
    start,
    shown,
    monkeypatch,
    capsys,
) -> None:
    play(0)
    with monkeypatch.context() as breakdown:
        breakdown.setattr(runner, "store_event", lambda *_, **__: 1 / 0)
        failed = start()
        wait_until(lambda: status(failed) == RunStatus.ERROR)

    (run,
     ) = shown()
    assert (run["id"], run["status"]) == (failed, "error")
    assert f"see the engine log for run {failed}" in run["error_message"]
    [report] = logged(capsys, "scenario_failed")
    assert report["run_id"] == failed
    assert "ZeroDivisionError" in report["exception"]

    played = start()
    wait_until(lambda: status(played) == RunStatus.COMPLETED)


@pytest.mark.parametrize("problem", [AutoReconnect("gone"), OperationError("full")])
def test_an_outage_is_two_lines_in_the_log_however_often_the_watcher_asks(
    problem: Exception,
    play,
    start,
    monkeypatch,
    capsys,
) -> None:
    claim_next = ScenarioRun.claim_next
    attempts = []

    def fail_five_times() -> ScenarioRun | None:
        attempts.append(problem)
        if len(attempts) <= 5:
            raise problem
        return claim_next()

    monkeypatch.setattr(ScenarioRun, "claim_next", fail_five_times)
    run_id = start()
    play(0)
    wait_until(lambda: status(run_id) == RunStatus.COMPLETED)
    wait_until(lambda: len(attempts) > 7)

    begin, end = logged(capsys)
    assert (begin["event"], begin["level"]) == ("scenarios_interrupted", "warning")
    assert begin["error"] == str(problem)
    assert (end["event"], end["level"]) == ("scenarios_resumed", "info")


def test_a_watcher_that_stumbles_over_a_mistake_logs_its_traceback(
    play,
    monkeypatch,
    capsys,
) -> None:
    attempts = []

    def stumble_twice() -> None:
        attempts.append("a mistake in the code")
        if len(attempts) <= 2:
            raise ZeroDivisionError(attempts[-1])

    monkeypatch.setattr(ScenarioRun, "claim_next", stumble_twice)
    play()
    wait_until(lambda: len(attempts) > 2)

    reports = logged(capsys)
    assert [report["event"] for report in reports] == ["scenario_watch_failed"] * 2
    assert all("a mistake in the code" in report["exception"] for report in reports)


@pytest.mark.parametrize("problem", [AutoReconnect("gone"), OperationError("full")])
def test_a_failure_is_recorded_once_the_database_can_store_it(
    problem: Exception,
    play,
    start,
    monkeypatch,
    capsys,
) -> None:
    finish = ScenarioRun.finish
    attempts = []

    def fail(*_: Any, **__: Any) -> None:
        raise problem

    def finish_at_the_third_attempt(run: ScenarioRun, *how: Any) -> None:
        attempts.append(how)
        if len(attempts) < 3:
            fail()
        finish(run, *how)

    monkeypatch.setattr(runner, "store_event", fail)
    monkeypatch.setattr(ScenarioRun, "finish", finish_at_the_third_attempt)
    play(0)
    run_id = start()
    wait_until(lambda: status(run_id) == RunStatus.ERROR)
    [report] = logged(capsys, "scenario_failed")
    assert (report["run_id"], report["error"]) == (run_id, str(problem))
    assert "exception" not in report


def test_a_run_that_has_ended_is_shown_for_a_while(start, shown) -> None:
    ended, active = start(), start()
    a_minute_ago = datetime.now(UTC) - timedelta(minutes = 1)
    ScenarioRun.objects(id = ended).update(started_at = a_minute_ago)
    ScenarioRun.get_by_id(ended).finish(RunStatus.COMPLETED)
    newest_first = [(run["id"], run["status"]) for run in shown()]
    assert newest_first == [(active, "running"), (ended, "completed")]

    long_ago = datetime.now(UTC) - timedelta(
        seconds = settings.SCENARIO_ENDED_SECONDS + 1
    )
    ScenarioRun.objects(id = ended).update(completed_at = long_ago)
    ScenarioRun.objects(id = active).update(started_at = long_ago)
    assert [run["id"] for run in shown()] == [active]


@pytest.mark.parametrize(
    "filename",
    [
        "missing.yml",
        "../../config.py",
        "../playbooks/brute_force_lateral.yml",
        "/etc/passwd"
    ],
)
def test_only_bundled_playbooks_can_be_started(
    filename: str,
    client,
    analyst,
) -> None:
    response = client.post(
        "/v1/scenarios/start",
        json = {"filename": filename},
        headers = analyst,
    )
    assert response.status_code == 404
    assert ScenarioRun.objects.count() == 0


def test_a_restarted_engine_closes_what_it_was_playing_and_keeps_requests() -> None:
    playing = ScenarioRun.request("Playing", PLAYBOOK)
    assert ScenarioRun.claim_next().id == playing.id
    waiting = ScenarioRun.request("Waiting", PLAYBOOK)

    assert ScenarioRun.stop_abandoned() == 1
    assert status(str(playing.id)) == RunStatus.STOPPED
    assert status(str(waiting.id)) == RunStatus.RUNNING
