"""
©AngelaMos | 2026
test_experiment.py

Tests the VigilExperiment MLflow context manager for run
lifecycle, parameter/metric logging, and status tagging

Uses the isolated_mlflow tracking store for isolation.
Validates run ID is set on context entry and None before,
log_params writes string values, log_metrics stores floats,
log_artifact uploads files to the artifact list,
python_version and platform system metadata tags are auto-
logged, and the commit if git can name it in time, MLflow does
not report the run to its makers, successful exit
tags status='completed', exception exit tags status='failed'
with the error message, a store that fails does not keep the
next run from starting, and the default store keeps
everything in one directory

Connects to:
  ml/__init__   - turns the reports of MLflow off
  ml/experiment - VigilExperiment
"""

import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import mlflow
import pytest
from sqlalchemy import make_url

from ml.experiment import VigilExperiment


BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse = True)
def _mlflow_tmp(isolated_mlflow: str) -> None:
    """
    Point MLflow at the throwaway store for isolation
    """
    mlflow.set_tracking_uri(isolated_mlflow)


def _output_of_a_new_process(
    script: str,
    directory: Path,
    **environment: str,
) -> str:
    """
    What a script prints where MLflow has not been imported yet. The proxy
    leads nowhere, so nothing leaves this machine
    """
    result = subprocess.run(
        [sys.executable,
         "-c",
         script],
        cwd = directory,
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(directory),
            "PYTHONPATH": str(BACKEND),
            "HTTPS_PROXY": "http://127.0.0.1:1",
            **environment,
        },
        capture_output = True,
        text = True,
        check = True,
    )
    return result.stdout.strip()


class TestVigilExperiment:
    """
    Test what a run leaves in the MLflow store
    """
    def test_creates_run_with_id(self) -> None:
        """
        Entering the context manager creates an MLflow run with a non-None run ID
        """
        with VigilExperiment("test-exp") as exp:
            assert exp.run_id is not None

    def test_run_id_is_none_before_enter(self) -> None:
        """
        run_id is None until the context manager is entered
        """
        exp = VigilExperiment("test-exp")
        assert exp.run_id is None

    def test_log_params(self) -> None:
        """
        log_params writes key-value pairs to the MLflow run as strings
        """
        with VigilExperiment("test-exp") as exp:
            exp.log_params({"lr": 0.001, "epochs": 10})
            run = mlflow.get_run(exp.run_id)
            assert run.data.params["lr"] == "0.001"
            assert run.data.params["epochs"] == "10"

    def test_log_metrics(self) -> None:
        """
        log_metrics stores numeric values on the MLflow run
        """
        with VigilExperiment("test-exp") as exp:
            exp.log_metrics({"f1": 0.95, "loss": 0.02})
            run = mlflow.get_run(exp.run_id)
            assert run.data.metrics["f1"] == 0.95

    def test_log_artifact(self, tmp_path: Path) -> None:
        """
        log_artifact uploads a file so it appears in the run's artifact list
        """
        artifact = tmp_path / "dummy.txt"
        artifact.write_text("test content")
        with VigilExperiment("test-exp") as exp:
            exp.log_artifact(artifact)
            run_id = exp.run_id
        client = mlflow.MlflowClient()
        artifacts = client.list_artifacts(run_id)
        names = [a.path for a in artifacts]
        assert "dummy.txt" in names

    def test_system_metadata_logged(self) -> None:
        """
        python_version and platform tags are added automatically on run start
        """
        with VigilExperiment("test-exp") as exp:
            run = mlflow.get_run(exp.run_id)
            assert "python_version" in run.data.tags
            assert "platform" in run.data.tags

    def test_run_names_the_commit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        A run leads to the code it was made with
        """
        answer = subprocess.CompletedProcess("git", 0, stdout = "99d3258\n")
        monkeypatch.setattr(subprocess, "run", lambda *_args, **_options: answer)

        with VigilExperiment("test-exp") as exp:
            run = mlflow.get_run(exp.run_id)
        assert run.data.tags["git_commit"] == "99d3258"

    def test_git_that_hangs_holds_the_training_up_for_a_moment(
        self,
        isolated_mlflow: str,
        tmp_path: Path,
    ) -> None:
        """
        Nobody but the project itself asks git, and the project does not wait
        for the answer for long. MLflow would ask only once in a process
        """
        calls = tmp_path / "calls"
        git = tmp_path / "bin" / "git"
        git.parent.mkdir()
        git.write_text(f'#!/bin/sh\necho "$@" >> {calls}\nexec sleep 10\n')
        git.chmod(0o755)
        script = (
            "from ml import experiment\n"
            "experiment.GIT_TIMEOUT_SECONDS = 1.0\n"
            "with experiment.VigilExperiment('test-exp') as run:\n"
            "    print(run.run_id)"
        )

        run_id = _output_of_a_new_process(
            script,
            tmp_path,
            PATH = f"{git.parent}:{os.environ['PATH']}",
            MLFLOW_TRACKING_URI = isolated_mlflow,
        )

        assert calls.read_text().splitlines() == ["rev-parse --short HEAD"]
        run = mlflow.get_run(run_id)
        assert run.data.tags["status"] == "completed"
        assert "git_commit" not in run.data.tags

    @pytest.mark.parametrize(
        ("choice",
         "reports"),
        [({},
          "False"),
         ({
             "MLFLOW_DISABLE_TELEMETRY": "false"
         },
          "True")],
        ids = ["default",
               "allowed"],
    )
    def test_mlflow_reports_to_nobody_by_default(
        self,
        choice: dict[str,
                     str],
        reports: str,
        tmp_path: Path,
    ) -> None:
        """
        A security tool that runs on somebody's machine tells nobody about it.
        MLflow decides that when it is imported
        """
        script = (
            "import ml.experiment, mlflow.telemetry as telemetry; "
            "print(telemetry.get_telemetry_client() is not None)"
        )

        assert _output_of_a_new_process(script, tmp_path, **choice) == reports

    @pytest.mark.parametrize(
        "failure",
        [FileNotFoundError("git"),
         PermissionError("git")],
        ids = ["missing",
               "forbidden"],
    )
    def test_run_does_without_the_commit(
        self,
        failure: Exception,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        A git that cannot be asked costs the hash, and not the training
        """
        monkeypatch.setattr(subprocess, "run", mock.Mock(side_effect = failure))

        for _ in range(2):
            with VigilExperiment("test-exp") as exp:
                pass
            run = mlflow.get_run(exp.run_id)
            assert run.data.tags["status"] == "completed"
            assert "git_commit" not in run.data.tags

    def test_store_that_failed_does_not_block_the_next_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        MLflow refuses to start a run while another one is open in the process
        """
        refusal = mock.Mock(side_effect = OSError("disk full"))
        with monkeypatch.context() as patch:
            patch.setattr(mlflow, "set_tag", refusal)
            with pytest.raises(OSError, match = "disk full"), VigilExperiment("test-exp"):
                pass

        assert mlflow.active_run() is None
        with VigilExperiment("test-exp") as exp:
            assert exp.run_id is not None

    def test_error_before_the_start_leaves_no_open_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Nobody would end that run, and it would block all that follow
        """
        failure = mock.Mock(side_effect = OSError("disk full"))
        monkeypatch.setattr("ml.experiment._system_tags", failure)

        with pytest.raises(OSError, match = "disk full"), VigilExperiment("test-exp"):
            pass
        assert mlflow.active_run() is None

    def test_completed_status_on_success(self) -> None:
        """
        Run tagged with status='completed' when the context exits cleanly
        """
        with VigilExperiment("test-exp") as exp:
            run_id = exp.run_id
        run = mlflow.get_run(run_id)
        assert run.data.tags["status"] == "completed"

    def test_failed_status_on_exception(self) -> None:
        """
        Run tagged with status='failed' and error message when an exception is raised
        """
        run_id = None
        with pytest.raises(ValueError), VigilExperiment("test-exp") as exp:
            run_id = exp.run_id
            raise ValueError("boom")
        run = mlflow.get_run(run_id)
        assert run.data.tags["status"] == "failed"
        assert "boom" in run.data.tags["error"]

    def test_history_is_in_one_directory(self, isolated_mlflow: str) -> None:
        """
        A volume for mlruns is enough to keep the database and the files
        """
        database = Path(make_url(isolated_mlflow).database)
        installation = database.parents[1]

        assert [path.name for path in installation.iterdir()] == ["mlruns"]
        assert database.parent.name == "mlruns"
        assert [*database.parent.glob("*/*/artifacts/conftest.py")]
