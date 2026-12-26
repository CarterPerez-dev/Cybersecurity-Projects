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
configure, and passed_gates boolean type

Connects to:
  ml/orchestrator - TrainingOrchestrator, TrainingResult
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import mlflow
import numpy as np
import pytest

from app.config import settings
from ml.orchestrator import TrainingOrchestrator, TrainingResult


N_FEATURES = 35
EPOCHS = 3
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
    Run the full pipeline once, away from the working tree
    """
    workdir = tmp_path_factory.mktemp("orchestrator")
    output_dir = workdir / "models"
    X, y = _make_dataset()
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(workdir)
        patch.setattr(settings, "mlflow_tracking_uri", mlflow_uri)
        orchestrator = TrainingOrchestrator(output_dir = output_dir, epochs = EPOCHS)
        yield TrainedRun(output_dir = output_dir, result = orchestrator.run(X, y))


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

    def test_passed_gates_is_bool(self, trained: TrainedRun) -> None:
        """
        passed_gates is a boolean value
        """
        assert isinstance(trained.result.passed_gates, bool)
