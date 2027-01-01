"""
©AngelaMos | 2026
scenario_ctrl.py

Business logic for scenario management

The API never plays a scenario itself. It records what should happen on
the ScenarioRun document, and the engine process follows it. Changing a
run that is already over answers with a conflict.

Key exports:
  list_available, list_running, start_scenario, stop_scenario,
  pause_scenario, resume_scenario, set_speed

Connects to:
  models/ScenarioRun.py - requests and changes runs
  scenarios/playbook.py - calls list_available and find
  routes/scenarios.py - called from route handlers
"""

from datetime import datetime, UTC
from typing import Any

from flask import g

from app.models.ScenarioRun import RunStatus, ScenarioRun
from app.scenarios.playbook import Playbook


def list_available() -> list[dict[str, Any]]:
    """
    Return metadata for all available playbook files
    """
    return Playbook.list_available()


def list_running() -> list[Any]:
    """
    Return the active scenario runs, and how the latest ones ended
    """
    return ScenarioRun.get_current_runs()


def start_scenario() -> ScenarioRun:
    """
    Ask the engine to play a bundled playbook
    """
    filename = g.validated.filename
    playbook = Playbook.find(filename)
    return ScenarioRun.request(playbook.name, filename)


def stop_scenario(run_id: str) -> ScenarioRun:
    """
    Stop an active scenario run
    """
    return ScenarioRun.get_by_id(run_id).change(
        status = RunStatus.STOPPED,
        completed_at = datetime.now(UTC),
    )


def pause_scenario(run_id: str) -> ScenarioRun:
    """
    Pause an active scenario run
    """
    return ScenarioRun.get_by_id(run_id).change(status = RunStatus.PAUSED)


def resume_scenario(run_id: str) -> ScenarioRun:
    """
    Resume a paused scenario run
    """
    return ScenarioRun.get_by_id(run_id).change(status = RunStatus.RUNNING)


def set_speed(run_id: str) -> ScenarioRun:
    """
    Adjust the playback speed of an active scenario
    """
    return ScenarioRun.get_by_id(run_id).change(speed = g.validated.speed)
