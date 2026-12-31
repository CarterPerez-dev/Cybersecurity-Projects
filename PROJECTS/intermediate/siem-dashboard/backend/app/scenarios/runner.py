"""
©AngelaMos | 2026
runner.py

Scenario playback

Runs inside the engine process. A watcher thread picks up the runs that
the API recorded and plays each one in a thread of its own, with 20%
jitter on the delays. Playback follows its ScenarioRun document: it
rereads it while waiting, so a pause, stop or speed change takes hold
within SCENARIO_POLL_SECONDS even in the middle of a long delay.

While MongoDB is away, the watcher goes on asking, and the log says once that
it cannot. A playback ends with an error then. Only a problem that is not the
database's comes with a traceback.

Key exports:
  watch - picks up requested runs until told to stop
  play - plays one run to its end

Connects to:
  config.py - reads SCENARIO_POLL_SECONDS
  core/logs.py - reports a missing database with Outage
  engine/pipeline.py - calls store_event for each playbook event
  models/ScenarioRun.py - claims, follows, and finishes runs
  scenarios/playbook.py - calls Playbook.find
  cli.py - starts the watcher
"""

import random
import threading

import structlog
from mongoengine import OperationError
from pymongo.errors import PyMongoError

from app.config import settings
from app.core.logs import Outage
from app.engine.pipeline import store_event
from app.models.ScenarioRun import RunStatus, ScenarioRun
from app.scenarios.playbook import Playbook


logger = structlog.get_logger()

JITTER_FACTOR = 0.2


def watch(stop: threading.Event) -> None:
    """
    Play every requested run until told to stop
    """
    outage = Outage("scenarios_interrupted", "scenarios_resumed")
    while not stop.wait(settings.SCENARIO_POLL_SECONDS):
        try:
            while (run := ScenarioRun.claim_next()) is not None:
                threading.Thread(
                    target = play,
                    args = (run,
                            stop),
                    name = f"scenario-{run.id}",
                    daemon = True,
                ).start()
        except (PyMongoError, OperationError) as exc:
            outage.failed(exc)
        except Exception:
            logger.exception("scenario_watch_failed")
        else:
            outage.worked()


def play(run: ScenarioRun, stop: threading.Event) -> None:
    """
    Play one run to its end, or to the point where it is stopped
    """
    try:
        for event in Playbook.find(run.filename).events:
            jitter = random.uniform(1 - JITTER_FACTOR, 1 + JITTER_FACTOR)  # noqa: S311
            if not _wait(run, event.delay_seconds * jitter, stop):
                return
            store_event(event.as_raw(), scenario_run_id = run.id)
            run.count_event()
        run.finish(RunStatus.COMPLETED)
    except Exception as exc:
        logger.error(
            "scenario_failed",
            run_id = str(run.id),
            error = str(exc),
            exc_info = not isinstance(exc,
                                      PyMongoError | OperationError),
        )
        _report_failure(run, stop)


def _report_failure(run: ScenarioRun, stop: threading.Event) -> None:
    """
    End the run with an error, as soon as MongoDB can be told so
    """
    while not stop.is_set():
        try:
            run.finish(
                RunStatus.ERROR,
                f"Playback failed, see the engine log for run {run.id}",
            )
            return
        except (PyMongoError, OperationError):
            stop.wait(settings.SCENARIO_POLL_SECONDS)


def _wait(run: ScenarioRun, seconds: float, stop: threading.Event) -> bool:
    """
    Let the delay before an event pass and say whether to continue

    Time spent paused does not count, and a new speed applies to what
    is left of the delay
    """
    remaining = seconds
    while True:
        run.reload()  # type: ignore[no-untyped-call]
        if not run.is_active:
            return False
        is_running = run.status == RunStatus.RUNNING
        if is_running and remaining <= 0:
            return True

        pause = settings.SCENARIO_POLL_SECONDS
        if is_running:
            pause = min(pause, remaining / run.speed)
            remaining -= pause * run.speed
        if stop.wait(pause):
            return False
