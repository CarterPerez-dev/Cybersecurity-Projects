"""
©AngelaMos | 2026
ScenarioRun.py

MongoEngine model for tracking scenario playback runs

A run is both the record of a playback and the way to control it. The
web process creates and changes the document, and the engine process
plays it and follows what it says. That keeps start, pause, stop and
speed working no matter which web worker handles the request.

Every status change is one conditional update, so a run that finishes
at the same moment as it is stopped ends in exactly one of the two.

Key exports:
  ScenarioRun - scenario run document with lifecycle methods
  RunStatus - StrEnum of possible run states

Connects to:
  config.py - reads SCENARIO_ENDED_SECONDS
  models/Base.py - extends BaseDocument
  core/errors.py - raises ConflictError when a run is already over
  scenarios/runner.py - claims, follows, and finishes runs
  controllers/scenario_ctrl.py - start, stop, pause, resume operations
"""

from typing import Any
from datetime import datetime, timedelta, UTC
from enum import StrEnum

from mongoengine import (
    BooleanField,
    StringField,
    DateTimeField,
    IntField,
    FloatField,
    Q,
)

from app.config import settings
from app.core.errors import ConflictError
from app.models.Base import BaseDocument


class RunStatus(StrEnum):
    """
    Possible states for a scenario run
    """
    RUNNING = "running"
    COMPLETED = "completed"
    STOPPED = "stopped"
    PAUSED = "paused"
    ERROR = "error"


ACTIVE_STATUSES = (RunStatus.RUNNING, RunStatus.PAUSED)
DEFAULT_SPEED = 1.0


class ScenarioRun(BaseDocument):
    """
    Tracks a scenario execution with status and event count
    """
    meta: dict[str, Any] = {  # noqa: RUF012
        "collection": "scenario_runs",
        "ordering": ["-started_at"],
        "indexes": ["status"],
    }

    scenario_name = StringField(required = True)
    filename = StringField(required = True)
    claimed = BooleanField(default = False)
    status = StringField(
        required = True,
        default = RunStatus.RUNNING,
        choices = [s.value for s in RunStatus],
    )
    started_at = DateTimeField(
        default = lambda: datetime.now(UTC),
    )
    completed_at = DateTimeField()
    events_generated = IntField(default = 0)
    speed = FloatField(default = DEFAULT_SPEED)
    error_message = StringField()

    @classmethod
    def request(cls, scenario_name: str, filename: str) -> ScenarioRun:
        """
        Record a run for the engine to pick up
        """
        run = cls(scenario_name = scenario_name, filename = filename)
        run.save()  # type: ignore[no-untyped-call]
        return run

    @classmethod
    def claim_next(cls) -> ScenarioRun | None:
        """
        Take the oldest requested run that nobody is playing yet
        """
        return cls.objects(  # type: ignore[no-untyped-call, no-any-return]
            status__in = ACTIVE_STATUSES,
            claimed = False,
        ).order_by("started_at").modify(set__claimed = True, new = True)

    @classmethod
    def stop_abandoned(cls) -> int:
        """
        Close runs whose playback ended together with an earlier engine
        """
        return cls.objects(  # type: ignore[no-untyped-call, no-any-return]
            status__in = ACTIVE_STATUSES,
            claimed__ne = False,
        ).update(
            set__status = RunStatus.STOPPED,
            set__completed_at = datetime.now(UTC),
        )

    @classmethod
    def get_current_runs(cls) -> list[Any]:
        """
        Return all runs that are active or ended a short while ago
        """
        shown_since = datetime.now(UTC) - timedelta(
            seconds = settings.SCENARIO_ENDED_SECONDS
        )
        is_active = Q(status__in = ACTIVE_STATUSES)
        just_ended = Q(completed_at__gte = shown_since)
        return list(cls.objects(is_active | just_ended))  # type: ignore[no-untyped-call]

    @property
    def is_active(self) -> bool:
        """
        Whether the run is still being played or paused
        """
        return self.status in ACTIVE_STATUSES

    def change(self, **updates: Any) -> ScenarioRun:
        """
        Apply updates to a run that is still active, or raise ConflictError
        """
        changed = self._change_if_active(**updates)
        if changed is None:
            raise ConflictError("This scenario run has already ended")
        return changed

    def finish(self, status: RunStatus, message: str | None = None) -> None:
        """
        End the run unless it was stopped first
        """
        self._change_if_active(
            status = status,
            completed_at = datetime.now(UTC),
            error_message = message,
        )

    def count_event(self) -> None:
        """
        Atomically increment the generated event counter
        """
        self.update(inc__events_generated = 1)  # type: ignore[no-untyped-call]

    def _change_if_active(self, **updates: Any) -> ScenarioRun | None:
        """
        Update the stored run in one step, only while it is active
        """
        return type(self).objects(  # type: ignore[no-untyped-call, no-any-return]
            id = self.id,
            status__in = ACTIVE_STATUSES,
        ).modify(
            new = True,
            set__updated_at = datetime.now(UTC),
            **{f"set__{field}": value
               for field, value in updates.items()},
        )
