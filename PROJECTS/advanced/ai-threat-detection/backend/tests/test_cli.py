"""
©AngelaMos | 2026
test_cli.py

Tests the Typer CLI command help output, argument
validation, what train leaves behind, and what config prints

TestCLICommands validates train --help shows csic-dir and
synthetic options, nonexistent csic-dir exits with error,
replay/serve/config/health --help exit cleanly, replay and
serve with expected content, and missing replay log file fails.
TestCLIServer checks that the address of the server comes
from the settings, and what health says about a server that
does not work. TestCLITrain replaces the orchestrator, whose
training takes minutes, and checks that models and metadata
end up where the backend looks for them, that models are kept
when the database cannot be reached, that an incomplete
dataset is reported, and that neither models the quality gates
rejected nor models for another directory are registered.
TestCLIConfig puts credentials into every setting that can
hold them and looks for them in the output

Connects to:
  cli/main   - Typer app with serve, train, replay, config,
               health commands
  app/config - settings the commands run with
"""

import re
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest import mock

import httpx
import pytest
from typer.testing import CliRunner, Result

from app.config import Settings, settings
from cli.main import app
from ml.metadata import MODEL_TYPES
from ml.orchestrator import TrainingResult
from ml.validation import ValidationResult


runner = CliRunner()

SITE_REQUEST = httpx.Request("GET", "http://site/health")

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _clean(text: str) -> str:
    """
    Strip ANSI escape codes and lowercase
    """
    return _ANSI_RE.sub("", text).lower()


class QuickTrainer:
    """
    Orchestrator that writes a small file for each model instead of training
    """
    def __init__(self, output_dir: Path, **_options: object) -> None:
        self._output_dir = output_dir

    def run(self, _X: object, _y: object) -> TrainingResult:
        """
        Report models that passed the quality gates
        """
        self._output_dir.mkdir(parents = True)
        for name in MODEL_TYPES:
            (self._output_dir / name).write_text(name)
        return TrainingResult(
            ae_metrics = {"ae_threshold": 0.5},
            rf_metrics = {},
            if_metrics = {},
            ensemble_metrics = ValidationResult(
                precision = 0.99,
                recall = 0.98,
                f1 = 0.97,
                pr_auc = 0.96,
                roc_auc = 0.95,
                confusion_matrix = [[5,
                                     0],
                                    [0,
                                     3]],
                passed_gates = True,
            ),
            passed_gates = True,
            output_dir = self._output_dir,
            mlflow_run_id = None,
        )


def _train(*options: str) -> Result:
    """
    Run vigil train on eight generated requests
    """
    return runner.invoke(
        app,
        ["train",
         "--synthetic-normal",
         "5",
         "--synthetic-attack",
         "3",
         *options],
    )


def _active_models(database: Path) -> set[tuple[str, int]]:
    """
    File and number of training samples of the models a database calls active
    """
    query = "SELECT artifact_path, training_samples FROM model_metadata WHERE is_active"
    with closing(sqlite3.connect(database)) as connection:
        return {*connection.execute(query)}


class TestCLICommands:
    """
    Test CLI help output and argument validation
    """
    def test_train_help_shows_csic_dir(
        self,
    ) -> None:
        """
        train --help shows csic-dir option
        """
        result = runner.invoke(app, ["train", "--help"])
        assert result.exit_code == 0
        assert "csic-dir" in _clean(result.output)

    def test_train_help_shows_synthetic_options(
        self,
    ) -> None:
        """
        train --help shows synthetic normal and attack options
        """
        result = runner.invoke(app, ["train", "--help"])
        assert result.exit_code == 0
        output = _clean(result.output)
        assert "synthetic-normal" in output
        assert "synthetic-attack" in output

    def test_train_invalid_csic_dir_fails(
        self,
    ) -> None:
        """
        train with nonexistent csic-dir exits with error
        """
        result = runner.invoke(
            app,
            [
                "train",
                "--csic-dir",
                "/nonexistent/csic",
                "--synthetic-normal",
                "0",
                "--synthetic-attack",
                "0",
            ],
        )
        assert result.exit_code != 0

    def test_replay_help(self) -> None:
        """
        replay --help exits cleanly and mentions log
        """
        result = runner.invoke(app, ["replay", "--help"])
        assert result.exit_code == 0
        assert "log" in _clean(result.output)

    def test_serve_help(self) -> None:
        """
        serve --help exits cleanly and mentions host
        """
        result = runner.invoke(app, ["serve", "--help"])
        assert result.exit_code == 0
        assert "host" in _clean(result.output)

    def test_config_help(self) -> None:
        """
        config --help exits cleanly
        """
        result = runner.invoke(app, ["config", "--help"])
        assert result.exit_code == 0

    def test_health_help(self) -> None:
        """
        health --help exits cleanly
        """
        result = runner.invoke(app, ["health", "--help"])
        assert result.exit_code == 0

    def test_replay_missing_log_fails(self) -> None:
        """
        replay with nonexistent log file exits with error
        """
        result = runner.invoke(
            app,
            [
                "replay",
                "--log-file",
                "/nonexistent/access.log",
            ],
        )
        assert result.exit_code != 0


class TestCLIServer:
    """
    Test which address serve listens on and health asks
    """
    @pytest.fixture(autouse = True)
    def configured_address(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        HOST and PORT as in the settings of a backend on the host
        """
        monkeypatch.setattr(settings, "host", "127.0.0.1")
        monkeypatch.setattr(settings, "port", 36969)

    @pytest.mark.parametrize(
        ("options",
         "address"),
        [
            ([],
             ("127.0.0.1",
              36969)),
            (["--host",
              "::1",
              "--port",
              "40000"],
             ("::1",
              40000)),
        ],
    )
    def test_serve_listens_where_it_is_told(
        self,
        options: list[str],
        address: tuple[str,
                       int],
    ) -> None:
        """
        HOST and PORT apply unless an option says otherwise
        """
        with mock.patch("uvicorn.run") as run:
            result = runner.invoke(app, ["serve", *options])

        assert result.exit_code == 0
        assert (run.call_args.kwargs["host"], run.call_args.kwargs["port"]) == address

    @pytest.mark.parametrize(
        ("host",
         "address"),
        [
            ("127.0.0.1",
             "127.0.0.1"),
            ("10.0.0.5",
             "10.0.0.5"),
            ("vigil.internal",
             "vigil.internal"),
            ("::1",
             "[::1]"),
            ("0.0.0.0",
             "localhost"),
            ("::",
             "localhost"),
            ("",
             "localhost"),
        ],
    )
    def test_health_asks_the_configured_server(
        self,
        host: str,
        address: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        It asks where serve would listen. A server that listens on every
        address of this machine is reached at localhost
        """
        monkeypatch.setattr(settings, "host", host)
        with mock.patch("httpx.get", side_effect = httpx.ConnectError("")) as get:
            result = runner.invoke(app, ["health"])

        assert result.exit_code == 1
        assert get.call_args.args[0] == f"http://{address}:36969/health"

    @pytest.mark.parametrize(
        ("answer",
         "message"),
        [
            (httpx.ConnectError("refused"),
             "Error: cannot reach the server: refused"),
            (
                httpx.ReadTimeout("timed out"),
                "Error: cannot reach the server: timed out"
            ),
            (
                httpx.RemoteProtocolError("disconnected"),
                "Error: cannot reach the server: disconnected"
            ),
            (
                [httpx.Response(502,
                                request = SITE_REQUEST)],
                "Error: server returned 502"
            ),
            (
                [
                    httpx.Response(
                        502,
                        request = SITE_REQUEST,
                        html = "<h1>Bad Gateway</h1>"
                    )
                ],
                "Error: server returned 502"
            ),
            (
                [
                    httpx.Response(
                        421,
                        request = SITE_REQUEST,
                        text = "not an address of the dashboard\n"
                    )
                ],
                "Error: server returned 421: not an address of the dashboard"
            ),
            (
                [httpx.Response(200,
                                request = SITE_REQUEST,
                                text = "ok")],
                "Error: http://127.0.0.1:36969 is not the address of a backend"
            ),
        ],
    )
    def test_health_names_what_is_wrong(
        self,
        answer: Exception | list[httpx.Response],
        message: str,
    ) -> None:
        """
        A server that is down, silent, broken, or another one ends the command
        with one line and not with a traceback
        """
        with mock.patch("httpx.get", side_effect = answer):
            result = runner.invoke(app, ["health"])

        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)
        assert result.output.splitlines() == [message]


class TestCLITrain:
    """
    Test where the train command puts models and their metadata
    """
    @pytest.fixture(autouse = True)
    def quick_training(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        Spare every test the training itself
        """
        monkeypatch.setattr("ml.orchestrator.TrainingOrchestrator", QuickTrainer)

    def test_models_and_metadata_go_where_the_backend_looks(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        MODEL_DIR and DATABASE_URL mean the same to the command as to the backend
        """
        models = tmp_path / "srv" / "vigil-models"
        monkeypatch.setattr(settings, "model_dir", str(models))
        monkeypatch.setattr(settings, "database_url", "sqlite+aiosqlite:///site.db")

        result = _train()

        assert result.exit_code == 0
        assert "Ensemble F1: 0.9700" in result.output
        assert "Ensemble PR-AUC: 0.9600" in result.output
        assert "Model metadata saved to database" in result.output
        assert {path.name for path in models.iterdir()} == MODEL_TYPES.keys()
        assert _active_models(tmp_path / "site.db") == {
            (str(path),
             8)
            for path in [models, *models.iterdir()]
        }

    def test_output_dir_leaves_the_models_in_use_alone(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Models can be trained without replacing the ones in MODEL_DIR, and the
        database keeps naming those
        """
        monkeypatch.setattr(settings, "database_url", "sqlite+aiosqlite:///site.db")
        assert _train().exit_code == 0
        in_use = _active_models(tmp_path / "site.db")

        result = _train("--output-dir", "experiment")

        assert result.exit_code == 0
        assert Path("experiment", "ae.onnx").exists()
        assert "Model metadata saved" not in result.output
        assert f"loads its models from {settings.model_dir}" in result.output
        assert _active_models(tmp_path / "site.db") == in_use
        assert in_use == {
            (str(path),
             8)
            for path in [Path(settings.model_dir), *Path(settings.model_dir).iterdir()]
        }

    def test_model_dir_can_be_spelled_out(self, tmp_path: Path) -> None:
        """
        The entrypoint of the container passes MODEL_DIR as an option
        """
        result = _train("--output-dir", str(tmp_path / settings.model_dir))

        assert result.exit_code == 0
        assert "Model metadata saved to database" in result.output

    def test_models_are_kept_without_a_database(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        A database that refuses the connection costs the metadata, and the
        warning does not repeat its password
        """
        monkeypatch.setattr(
            settings,
            "database_url",
            "postgresql+asyncpg://vigil:hunter2@127.0.0.1:1/angelusvigil",
        )

        result = _train()

        assert result.exit_code == 0
        assert "Warning: could not save metadata to DB: " in result.output
        assert "Model metadata saved" not in result.output
        assert "hunter2" not in result.output
        assert Path(settings.model_dir, "ae.onnx").exists()

    def test_missing_part_of_the_csic_dataset_is_reported(self, tmp_path: Path) -> None:
        """
        A training on two of the three files says so
        """
        for name in ("normalTrafficTraining.txt", "anomalousTrafficTest.txt"):
            (tmp_path / name).write_text("GET http://localhost:8080/ HTTP/1.1\n\n")

        result = _train("--csic-dir", str(tmp_path))

        assert result.exit_code == 0
        assert "normalTrafficTest.txt is missing" in result.output
        assert "Total: 10 samples" in result.output

    def test_train_does_not_register_rejected_models(self) -> None:
        """
        Models that fail the quality gates end the command with an error, and
        the database keeps naming the ones in use
        """
        rejected = mock.Mock(
            ensemble_metrics = mock.Mock(f1 = 0.1,
                                         pr_auc = 0.3),
            passed_gates = False,
        )
        with (
                mock.patch.object(QuickTrainer,
                                  "run",
                                  return_value = rejected),
                mock.patch("cli.main._write_metadata") as write_metadata,
        ):
            result = _train()

        assert result.exit_code == 1
        assert "not replaced" in _clean(result.output)
        write_metadata.assert_not_called()


class TestCLIConfig:
    """
    Test that the output of the config command can be shown to others
    """
    @pytest.mark.parametrize(
        "url",
        [
            "postgresql://mlflow:hunter2@db:5432/mlflow",
            "redis://:hunter2@redis:6379",
            "https://hunter2@mlflow.example.com",
            "postgresql://db/mlflow?user=mlflow&password=hunter2",
        ],
    )
    def test_config_prints_no_credentials(
        self,
        url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Credentials are masked whatever the name of the setting they are in
        """
        for name, field in Settings.model_fields.items():
            if field.annotation is str:
                monkeypatch.setattr(settings, name, url)

        lines = runner.invoke(app, ["config"]).output.splitlines()

        assert len(lines) == len(Settings.model_fields)
        assert [line for line in lines if "hunter2" in line] == []

    def test_config_prints_everything_else(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        A URL keeps its address, and other values are printed as they are
        """
        monkeypatch.setattr(
            settings,
            "mlflow_tracking_uri",
            "postgresql://mlflow:hunter2@db:5432/mlflow",
        )

        lines = runner.invoke(app, ["config"]).output.splitlines()

        assert "  mlflow_tracking_uri: postgresql://***:***@db:5432/mlflow" in lines
        assert f"  database_url: {settings.database_url}" in lines
        assert f"  model_dir: {settings.model_dir}" in lines
        assert f"  batch_size: {settings.batch_size}" in lines
