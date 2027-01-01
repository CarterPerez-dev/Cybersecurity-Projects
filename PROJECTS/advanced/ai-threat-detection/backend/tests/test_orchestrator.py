"""
©AngelaMos | 2026
test_orchestrator.py

Tests the TrainingOrchestrator pipeline from data splitting
through model export, validation, and MLflow logging

Trains once per module and checks every output of that run:
all 5 files are produced (ae.onnx, rf.onnx, if.onnx,
scaler.json, threshold.json), TrainingResult dataclass
structure, scaler.json keys (center, scale, n_features),
threshold.json float value, per-model metrics presence
(ae_threshold, rf f1, if n_samples), ensemble validation
metrics, the MLflow run landing in the store that settings
configure with files that can be loaded on their own, and the
threshold percentile and ensemble weights
coming from settings. A second run on shuffled labels fails
the quality gates and must leave the output directory alone

Connects to:
  ml/orchestrator          - TrainingOrchestrator,
                             TrainingResult
  core/detection/inference - InferenceEngine
"""

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import mlflow
import numpy as np
import pytest

from app.config import settings
from app.core.detection.inference import InferenceEngine
from ml import orchestrator as orchestrator_module
from ml.orchestrator import TrainingOrchestrator, TrainingResult


N_FEATURES = 35
EPOCHS = 3
PERCENTILE = 90.0
WEIGHTS = {"ae": 0.2, "rf": 0.5, "if": 0.3}
EXPECTED_FILES = [
    "ae.onnx",
    "rf.onnx",
    "if.onnx",
    "scaler.json",
    "threshold.json",
]


@dataclass
class TrainedRun:
    """
    One finished training run and where it wrote its models
    """

    output_dir: Path
    result: TrainingResult
    autoencoder_options: dict[str, object]
    gate_options: dict[str, object]


def _recording(
    function: Callable[...,
                       object],
    options: dict[str,
                  object],
) -> Callable[...,
              object]:
    """
    Wrap a training step so that its keyword arguments are kept
    """
    def call(*args: object, **kwargs: object) -> object:
        """
        Note the keyword arguments, and run the step with them
        """
        options.update(kwargs)
        return function(*args, **kwargs)

    return call


def _make_dataset() -> tuple[np.ndarray, np.ndarray]:
    """
    Generate a small synthetic dataset for testing
    """
    rng = np.random.default_rng(42)
    X_normal = rng.standard_normal((200, N_FEATURES)).astype(np.float32)
    X_attack = (rng.standard_normal((80, N_FEATURES)).astype(np.float32) + 2.0)
    X = np.vstack([X_normal, X_attack])
    y = np.array([0] * 200 + [1] * 80, dtype = np.int32)
    return X, y


@pytest.fixture(scope = "module")
def trained(
    tmp_path_factory: pytest.TempPathFactory,
    mlflow_uri: str,
) -> Iterator[TrainedRun]:
    """
    Run the full pipeline once, away from the working tree and with
    tuning settings that differ from their defaults
    """
    workdir = tmp_path_factory.mktemp("orchestrator")
    output_dir = workdir / "models"
    X, y = _make_dataset()
    steps: dict[str,
                dict[str,
                     object]] = {
                         "train_autoencoder": {},
                         "validate_ensemble": {}
                     }
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(workdir)
        patch.setattr(settings, "mlflow_tracking_uri", mlflow_uri)
        patch.setattr(settings, "ae_threshold_percentile", PERCENTILE)
        for model, weight in WEIGHTS.items():
            patch.setattr(settings, f"ensemble_weight_{model}", weight)
        for step, options in steps.items():
            function = getattr(orchestrator_module, step)
            patch.setattr(orchestrator_module, step, _recording(function, options))
        orchestrator = TrainingOrchestrator(output_dir = output_dir, epochs = EPOCHS)
        yield TrainedRun(
            output_dir = output_dir,
            result = orchestrator.run(X,
                                      y),
            autoencoder_options = steps["train_autoencoder"],
            gate_options = steps["validate_ensemble"],
        )


class TestTrainingOrchestrator:
    """
    Test the end-to-end training orchestrator
    """
    def test_produces_all_output_files(self, trained: TrainedRun) -> None:
        """
        Orchestrator produces all 5 expected output files
        """
        for filename in EXPECTED_FILES:
            assert (trained.output_dir / filename).exists(), f"Missing {filename}"

    def test_returns_training_result(self, trained: TrainedRun) -> None:
        """
        Returns a TrainingResult dataclass
        """
        assert isinstance(trained.result, TrainingResult)

    def test_scaler_json_has_required_keys(self, trained: TrainedRun) -> None:
        """
        scaler.json contains center, scale, and n_features
        """
        scaler_data = json.loads((trained.output_dir / "scaler.json").read_text())
        assert "center" in scaler_data
        assert "scale" in scaler_data
        assert "n_features" in scaler_data

    def test_threshold_json_has_float(self, trained: TrainedRun) -> None:
        """
        threshold.json contains a float threshold value
        """
        threshold_data = json.loads((trained.output_dir / "threshold.json").read_text())
        assert isinstance(threshold_data["threshold"], float)

    def test_result_has_per_model_metrics(self, trained: TrainedRun) -> None:
        """
        TrainingResult includes metrics for each model
        """
        assert "ae_threshold" in trained.result.ae_metrics
        assert "f1" in trained.result.rf_metrics
        assert "n_samples" in trained.result.if_metrics

    def test_ensemble_metrics_present(self, trained: TrainedRun) -> None:
        """
        Ensemble validation metrics are populated
        """
        assert trained.result.ensemble_metrics is not None
        assert 0.0 <= trained.result.ensemble_metrics.f1 <= 1.0

    def test_run_is_recorded_in_configured_store(
        self,
        trained: TrainedRun,
        mlflow_uri: str,
    ) -> None:
        """
        The run ID in the result resolves in the store settings point at
        """
        assert trained.result.mlflow_run_id is not None
        client = mlflow.MlflowClient(tracking_uri = mlflow_uri)
        run = client.get_run(trained.result.mlflow_run_id)
        assert run.data.params["epochs"] == str(EPOCHS)
        assert run.data.tags["status"] == "completed"

    def test_recorded_models_can_be_used(
        self,
        trained: TrainedRun,
        mlflow_uri: str,
        tmp_path: Path,
    ) -> None:
        """
        The files of a run, taken out of MLflow, are the models that were
        published, and nothing is missing
        """
        recorded = mlflow.artifacts.download_artifacts(
            run_id = trained.result.mlflow_run_id,
            dst_path = str(tmp_path),
            tracking_uri = mlflow_uri,
        )

        engine = InferenceEngine(recorded)
        assert engine.is_loaded
        assert engine.version == InferenceEngine(str(trained.output_dir)).version

    def test_threshold_percentile_comes_from_settings(
        self,
        trained: TrainedRun,
    ) -> None:
        """
        AE_THRESHOLD_PERCENTILE decides where the anomaly threshold lies
        """
        assert trained.autoencoder_options["percentile"] == PERCENTILE

    def test_gates_judge_the_configured_weights(self, trained: TrainedRun) -> None:
        """
        The quality gates score the ensemble with the weights traffic is scored with
        """
        assert trained.gate_options["ensemble_weights"] == WEIGHTS

    def test_models_that_pass_the_gates_are_published(
        self,
        trained: TrainedRun,
    ) -> None:
        """
        The output directory holds the models and nothing left over
        """
        assert trained.result.passed_gates is True
        assert {path.name for path in trained.output_dir.iterdir()} == {*EXPECTED_FILES}
        assert InferenceEngine(str(trained.output_dir)).is_loaded

    @pytest.mark.usefixtures("isolated_mlflow")
    def test_models_that_fail_the_gates_replace_nothing(self, tmp_path: Path) -> None:
        """
        The models in use stay as they are, and the rejected ones can be
        examined in MLflow
        """
        live = tmp_path / "models"
        live.mkdir()
        for name in EXPECTED_FILES:
            (live / name).write_bytes(b"in use")
        X, y = _make_dataset()
        np.random.default_rng(0).shuffle(y)

        result = TrainingOrchestrator(output_dir = live, epochs = 1).run(X, y)

        assert result.passed_gates is False
        assert {
            path.name: path.read_bytes()
            for path in live.iterdir()
        } == dict.fromkeys(EXPECTED_FILES,
                           b"in use")
        artifacts = mlflow.artifacts.list_artifacts(run_id = result.mlflow_run_id)
        assert {artifact.path for artifact in artifacts} == {*EXPECTED_FILES}
