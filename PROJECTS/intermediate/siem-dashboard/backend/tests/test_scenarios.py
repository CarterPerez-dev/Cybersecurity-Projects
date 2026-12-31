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
  Failures - a run that breaks points to the engine log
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

import pytest

from app.config import settings
from app.models.LogEvent import LogEvent
from app.models.ScenarioRun import RunStatus, ScenarioRun
from app.scenarios.playbook import Playbook, PlaybookEvent
from app.scenarios.runner import watch
from tests.conftest import wait_until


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


def test_a_scenario_that_fails_says_so(play, start, monkeypatch) -> None:
    play(0)
    monkeypatch.setattr(Playbook, "find", lambda _: Playbook("Test", "", [], [], []))
    run_id = start()
    monkeypatch.setattr(Playbook, "find", lambda _: 1 / 0)
    run = ScenarioRun.request("Broken", PLAYBOOK)
    wait_until(lambda: status(str(run.id)) == RunStatus.ERROR)
    assert "engine log" in ScenarioRun.get_by_id(run.id).error_message
    assert status(run_id) in (RunStatus.COMPLETED, RunStatus.ERROR)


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
