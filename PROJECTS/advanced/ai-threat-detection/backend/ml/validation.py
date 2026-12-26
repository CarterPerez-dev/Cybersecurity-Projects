"""
©AngelaMos | 2026
validation.py

Post-training ensemble validation with quality gates for
deployment readiness

validate_ensemble loads all 3 ONNX models via
InferenceEngine, runs batch prediction on held-out test
data, normalizes per-model raw scores (AE reconstruction
error against threshold, IF anomaly scores), fuses them
via weighted average (default weights: AE 0.4, RF 0.4,
IF 0.2), applies a 0.5 binary threshold, and computes
precision, recall, F1, PR-AUC, and ROC-AUC. Quality
gates require PR-AUC >= 0.85 and F1 >= 0.80 for
passed_gates to be True. Returns a ValidationResult
dataclass with all metrics, confusion matrix, per-gate
pass/fail details, and the same metrics for each model
alone

Connects to:
  core/detection/ensemble  - normalize_predictions,
                             fuse_scores, default weights
  core/detection/inference - InferenceEngine ONNX runtime
  ml/orchestrator          - called after training to gate
                             deployment
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from app.core.detection.ensemble import (
    DEFAULT_ENSEMBLE_WEIGHTS,
    fuse_scores,
    normalize_predictions,
)
from app.core.detection.inference import InferenceEngine


logger = logging.getLogger(__name__)

BINARY_THRESHOLD = 0.5


@dataclass
class ValidationResult:
    """
    Ensemble validation metrics and gate results
    """

    precision: float
    recall: float
    f1: float
    pr_auc: float
    roc_auc: float
    confusion_matrix: list[list[int]]
    passed_gates: bool
    gate_details: dict[str, bool] = field(default_factory = dict)
    model_metrics: dict[str, dict[str, float]] = field(default_factory = dict)


def classification_metrics(y_true: np.ndarray, scores: np.ndarray) -> dict[str, float]:
    """
    How well scores in [0, 1] tell attacks from ordinary requests
    """
    y_pred = (scores >= BINARY_THRESHOLD).astype(np.int32)
    return {
        "precision": float(precision_score(y_true,
                                           y_pred,
                                           zero_division = 0)),
        "recall": float(recall_score(y_true,
                                     y_pred,
                                     zero_division = 0)),
        "f1": float(f1_score(y_true,
                             y_pred,
                             zero_division = 0)),
        "pr_auc": float(average_precision_score(y_true,
                                                scores)),
        "roc_auc": float(roc_auc_score(y_true,
                                       scores)),
    }


def validate_ensemble(
    model_dir: Path,
    X_test: np.ndarray,
    y_test: np.ndarray,
    ensemble_weights: dict[str,
                           float] | None = None,
    pr_auc_gate: float = 0.85,
    f1_gate: float = 0.80,
) -> ValidationResult:
    """
    Run all 3 models on test data and compute classification metrics for the
    ensemble and for each model alone
    """
    weights = ensemble_weights or DEFAULT_ENSEMBLE_WEIGHTS

    engine = InferenceEngine(model_dir = str(model_dir))
    if not engine.is_loaded:
        raise RuntimeError(f"Failed to load models from {model_dir}")

    raw_scores = engine.predict(
        X_test.astype(np.float32),
    )
    if raw_scores is None:
        raise RuntimeError("Inference returned None")

    normalized = normalize_predictions(raw_scores, engine.threshold)
    fused = np.array([fuse_scores(scores, weights) for scores in normalized])

    metrics = classification_metrics(y_test, fused)
    model_metrics = {
        model:
        classification_metrics(
            y_test,
            np.array([scores[model]
                      for scores in normalized]),
        )
        for model in raw_scores
    }
    cm = confusion_matrix(y_test, fused >= BINARY_THRESHOLD).tolist()

    pr_auc_passed = metrics["pr_auc"] >= pr_auc_gate
    f1_passed = metrics["f1"] >= f1_gate
    gate_details = {
        "pr_auc": pr_auc_passed,
        "f1": f1_passed,
    }

    logger.info(
        "Validation: precision=%.3f recall=%.3f "
        "f1=%.3f pr_auc=%.3f roc_auc=%.3f",
        *metrics.values(),
    )

    return ValidationResult(
        **metrics,
        confusion_matrix = cm,
        passed_gates = pr_auc_passed and f1_passed,
        gate_details = gate_details,
        model_metrics = model_metrics,
    )
