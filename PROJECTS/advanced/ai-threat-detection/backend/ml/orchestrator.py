"""
©AngelaMos | 2026
orchestrator.py

End-to-end training pipeline orchestrator for the 3-model ML ensemble

TrainingOrchestrator.run accepts (X, y) arrays, calls
prepare_training_data for stratified splitting with SMOTE,
trains the autoencoder on normal-only data, random forest
on labeled data, and isolation forest on normal-only data,
exports all three to ONNX (ae.onnx, rf.onnx, if.onnx)
plus scaler.json and threshold.json, runs validate_ensemble
against the held-out test set with PR-AUC and F1 quality
gates, and logs parameters, metrics, and artifacts to MLflow
via VigilExperiment. The autoencoder's threshold percentile,
the number of threads, and the weights the gates score with
come from settings.
Returns a TrainingResult dataclass aggregating per-model
metrics, gate status, output directory, and MLflow run ID

The backend loads whatever is in the output directory at its
next start. New models are therefore exported and validated
in a staging directory and only moved over the old ones once
they passed the gates. That is the last step, so whatever
else fails leaves the old ones in place, and the error goes
to the caller. The staging directory is inside the
output directory, because that is a volume of its own in
Docker, and a file can only be moved in one step within a
filesystem

Connects to:
  ml/experiment         - VigilExperiment context manager
  ml/export_onnx        - ONNX export functions
  ml/splitting          - prepare_training_data
  ml/train_autoencoder  - train_autoencoder
  ml/train_classifiers  - train_random_forest, train_isolation_forest
  ml/validation         - validate_ensemble
  cli/main              - called from train command
  api/models_api        - called from retrain endpoint
"""

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np

from ml.experiment import VigilExperiment
from ml.export_onnx import (
    export_autoencoder,
    export_isolation_forest,
    export_random_forest,
)
from ml.splitting import TrainingSplit, prepare_training_data
from ml.train_autoencoder import train_autoencoder
from ml.train_classifiers import (
    train_isolation_forest,
    train_random_forest,
)
from ml.validation import ValidationResult, validate_ensemble

from app.config import settings
from app.core.features.mappings import FEATURE_ORDER


logger = logging.getLogger(__name__)

N_FEATURES = 35

AE_FILENAME = "ae.onnx"
RF_FILENAME = "rf.onnx"
IF_FILENAME = "if.onnx"
SCALER_FILENAME = "scaler.json"
THRESHOLD_FILENAME = "threshold.json"
ARTIFACT_FILENAMES = (
    AE_FILENAME,
    RF_FILENAME,
    IF_FILENAME,
    SCALER_FILENAME,
    THRESHOLD_FILENAME,
)

STAGING_PREFIX = ".staging-"


@dataclass
class TrainingResult:
    """
    Aggregated results from a full training pipeline run
    """

    ae_metrics: dict[str, float]
    rf_metrics: dict[str, float]
    if_metrics: dict[str, float]
    ensemble_metrics: ValidationResult
    passed_gates: bool
    output_dir: Path
    mlflow_run_id: str | None


class TrainingOrchestrator:
    """
    End-to-end training pipeline that splits data, trains all 3 models,
    exports to ONNX, validates the ensemble, logs to MLflow, and
    publishes models that passed the quality gates
    """
    def __init__(
        self,
        output_dir: Path,
        experiment_name: str = "angelusvigil-training",
        epochs: int = 100,
        batch_size: int = 256,
    ) -> None:
        self._output_dir = output_dir
        self._experiment_name = experiment_name
        self._epochs = epochs
        self._batch_size = batch_size

    def run(
        self,
        X: np.ndarray,
        y: np.ndarray,
    ) -> TrainingResult:
        """
        Execute the full training pipeline
        """
        self._output_dir.mkdir(parents = True, exist_ok = True)

        with TemporaryDirectory(
                prefix = STAGING_PREFIX,
                dir = self._output_dir,
        ) as staging_name:
            staging = Path(staging_name)
            result = self._train(X, y, staging)

            if result.passed_gates:
                for name in ARTIFACT_FILENAMES:
                    (staging / name).replace(self._output_dir / name)
                logger.info("Published models to %s", self._output_dir)
            else:
                logger.warning("Models rejected by the quality gates")

        logger.info(
            "Training complete: passed_gates=%s run_id=%s",
            result.passed_gates,
            result.mlflow_run_id,
        )
        return result

    def _train(
        self,
        X: np.ndarray,
        y: np.ndarray,
        staging: Path,
    ) -> TrainingResult:
        """
        Train all 3 models, export them to the staging directory, and judge
        them there. Any error means that there is no verdict
        """
        split = prepare_training_data(X, y)

        logger.info(
            "Split: train=%d val=%d test=%d normal_train=%d",
            len(split.X_train),
            len(split.X_val),
            len(split.X_test),
            len(split.X_normal_train),
        )

        tracked_run = VigilExperiment(
            self._experiment_name,
            tracking_uri = settings.mlflow_tracking_uri,
        )
        with tracked_run as experiment:
            experiment.log_params(
                {
                    "epochs": self._epochs,
                    "batch_size": self._batch_size,
                    "n_samples": len(X),
                    "n_attack": int(np.sum(y == 1)),
                    "n_normal": int(np.sum(y == 0)),
                    "n_features": X.shape[1],
                }
            )

            ae_result = self._train_ae(
                split.X_normal_train,
                split.X_val[split.y_val == 0],
            )
            ae_metrics = {
                "ae_threshold": ae_result["threshold"],
                "ae_final_train_loss": ae_result["history"]["train_loss"][-1],
                "ae_final_val_loss": ae_result["history"]["val_loss"][-1],
            }

            rf_result = self._train_rf(split)
            rf_metrics = rf_result["metrics"]

            if_result = self._train_if(split.X_normal_train)
            if_metrics = if_result["metrics"]

            self._export_models(staging, ae_result, rf_result, if_result)
            for name in ARTIFACT_FILENAMES:
                experiment.log_artifact(staging / name)

            experiment.log_metrics(ae_metrics)
            experiment.log_metrics({f"rf_{k}": v for k, v in rf_metrics.items()})

            ensemble = validate_ensemble(
                staging,
                split.X_test,
                split.y_test,
                ensemble_weights = settings.ensemble_weights,
            )
            experiment.log_metrics(
                {
                    "ensemble_precision": ensemble.precision,
                    "ensemble_recall": ensemble.recall,
                    "ensemble_f1": ensemble.f1,
                    "ensemble_pr_auc": ensemble.pr_auc,
                    "ensemble_roc_auc": ensemble.roc_auc,
                }
            )

        return TrainingResult(
            ae_metrics = ae_metrics,
            rf_metrics = rf_metrics,
            if_metrics = if_metrics,
            ensemble_metrics = ensemble,
            passed_gates = ensemble.passed_gates,
            output_dir = self._output_dir,
            mlflow_run_id = experiment.run_id,
        )

    def _train_ae(self, X_train: np.ndarray, X_val: np.ndarray) -> dict[str, Any]:
        """
        Train the autoencoder on normal-only data
        """
        logger.info(
            "Training autoencoder (%d epochs, %d samples)",
            self._epochs,
            len(X_train),
        )
        return train_autoencoder(
            X_train,
            X_val,
            epochs = self._epochs,
            batch_size = self._batch_size,
            percentile = settings.ae_threshold_percentile,
            threads = settings.training_threads,
        )

    def _train_rf(self, split: TrainingSplit) -> dict[str, Any]:
        """
        Train the random forest classifier
        """
        logger.info(
            "Training random forest (%d samples)",
            len(split.X_train),
        )
        return train_random_forest(
            split.X_train,
            split.y_train,
            split.X_val,
            split.y_val,
            threads = settings.training_threads,
        )

    def _train_if(self, X_normal: np.ndarray) -> dict[str, Any]:
        """
        Train the isolation forest on normal-only data
        """
        logger.info(
            "Training isolation forest (%d samples)",
            len(X_normal),
        )
        return train_isolation_forest(
            X_normal,
            threads = settings.training_threads,
        )

    @staticmethod
    def _export_models(
        directory: Path,
        ae_result: dict[str,
                        Any],
        rf_result: dict[str,
                        Any],
        if_result: dict[str,
                        Any],
    ) -> None:
        """
        Export all 3 models to ONNX and save scaler/threshold
        """
        export_autoencoder(
            ae_result["model"],
            directory / AE_FILENAME,
        )
        ae_result["scaler"].save_json(
            directory / SCALER_FILENAME,
            feature_names = list(FEATURE_ORDER),
        )
        threshold_data = {"threshold": ae_result["threshold"]}
        (directory / THRESHOLD_FILENAME).write_text(
            json.dumps(threshold_data,
                       indent = 2)
        )

        export_random_forest(
            rf_result["model"],
            N_FEATURES,
            directory / RF_FILENAME,
        )

        export_isolation_forest(
            if_result["model"],
            N_FEATURES,
            directory / IF_FILENAME,
        )
