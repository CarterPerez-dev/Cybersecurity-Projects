"""
©AngelaMos | 2026
experiment.py

MLflow experiment context manager with automatic system
metadata logging

VigilExperiment wraps mlflow.start_run/end_run as a context
manager, recording Python version, platform, and git commit
hash on entry, and setting status/error tags on exit.
Provides log_params, log_metrics (with optional step), and
log_artifact convenience methods. _get_git_hash shells out
to git rev-parse --short HEAD, and a run without an answer
in time has no hash

mlflow.start_run would ask git as well, and wait for as long
as git takes. It only does that for a run it creates itself,
so the client creates the run, and start_run opens that one

MLflow refuses to start a run while the process has another
one open. Nothing that can fail therefore comes between the
start of a run and its with block, and the run ends even if
the store refuses the last tags

Connects to:
  ml/__init__      - turns the reports of MLflow off
  ml/orchestrator  - used to wrap the full training run
"""

import platform
import subprocess
import sys
from pathlib import Path
from types import TracebackType

import mlflow


GIT_TIMEOUT_SECONDS = 5.0


class VigilExperiment:
    """
    Context manager wrapping MLflow experiment runs
    with automatic system metadata logging
    """
    def __init__(
        self,
        experiment_name: str,
        tracking_uri: str | None = None,
    ) -> None:
        self._experiment_name = experiment_name
        self._tracking_uri = tracking_uri
        self._run_id: str | None = None

    @property
    def run_id(self) -> str | None:
        """
        The MLflow run ID, set after entering context
        """
        return self._run_id

    def __enter__(self) -> VigilExperiment:
        if self._tracking_uri is not None:
            mlflow.set_tracking_uri(self._tracking_uri)
        experiment = mlflow.set_experiment(self._experiment_name)
        run = mlflow.MlflowClient().create_run(
            experiment.experiment_id,
            tags = _system_tags(),
        )
        self._run_id = mlflow.start_run(run.info.run_id).info.run_id
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        try:
            if exc_type is not None:
                mlflow.set_tag("status", "failed")
                mlflow.set_tag("error", str(exc_val)[: 500])
            else:
                mlflow.set_tag("status", "completed")
        finally:
            mlflow.end_run()

    def log_params(self, params: dict[str, object]) -> None:
        """
        Log a dictionary of parameters to the active run
        """
        mlflow.log_params(params)

    def log_metrics(
        self,
        metrics: dict[str,
                      float],
        step: int | None = None,
    ) -> None:
        """
        Log a dictionary of metrics to the active run
        """
        mlflow.log_metrics(metrics, step = step)

    def log_artifact(self, path: Path | str) -> None:
        """
        Log a local file as an artifact
        """
        mlflow.log_artifact(str(path))


def _system_tags() -> dict[str, str]:
    """
    Python version, platform, and git commit hash, if there is one
    """
    tags = {
        "python_version": sys.version.split()[0],
        "platform": platform.system(),
    }
    git_hash = _get_git_hash()
    if git_hash is not None:
        tags["git_commit"] = git_hash
    return tags


def _get_git_hash() -> str | None:
    """
    Return the short git commit hash or None
    """
    try:
        result = subprocess.run(
            ["git",
             "rev-parse",
             "--short",
             "HEAD"],
            capture_output = True,
            text = True,
            timeout = GIT_TIMEOUT_SECONDS,
            check = False,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None
