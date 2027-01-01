"""
©AngelaMos | 2026
inference.py

ONNX-based inference engine for the 3-model ML ensemble

InferenceEngine loads autoencoder (ae.onnx), random
forest (rf.onnx), and isolation forest (if.onnx) sessions
plus the FeatureScaler (scaler.json) and anomaly threshold
(threshold.json) from a model directory. predict runs all 3
models on a batch of feature vectors: normalizes autoencoder
input with the scaler the autoencoder was trained with,
computes reconstruction MSE for ae scores, extracts attack
probability from skl2onnx RF output format via _extract_
rf_proba, and returns raw IF decision scores. Returns
None when models are unavailable. Each ONNX session uses
single-threaded execution (inter/intra_op_num_threads=1).
version names the loaded models. It is computed from their
files at load time, because a retrain can replace the files
while the engine goes on with what it has loaded

Connects to:
  factory.py         - _load_inference_engine at startup, with
                        settings.model_dir
  core/ingestion/
    pipeline         - batch inference in scoring stage
  ml/export_onnx     - produces the ONNX model files
  ml/metadata        - compute_model_version
  ml/scaler          - FeatureScaler
"""

import json
import logging
from pathlib import Path
from typing import Any

import numpy as np

from app.core.features.mappings import FEATURE_ORDER
from ml.metadata import compute_model_version
from ml.scaler import FeatureScaler

try:
    import onnxruntime as ort
except ImportError:
    ort = None

logger = logging.getLogger(__name__)

AE_FILENAME = "ae.onnx"
RF_FILENAME = "rf.onnx"
IF_FILENAME = "if.onnx"
SCALER_FILENAME = "scaler.json"
THRESHOLD_FILENAME = "threshold.json"


class InferenceEngine:
    """
    ONNX-based inference engine for the 3-model ML ensemble

    Loads autoencoder, random forest, and isolation forest ONNX sessions
    from a model directory. Returns None for predictions when models
    are not available
    """
    def __init__(self, model_dir: str) -> None:
        self._ae_session: ort.InferenceSession | None = None
        self._rf_session: ort.InferenceSession | None = None
        self._if_session: ort.InferenceSession | None = None
        self._scaler: FeatureScaler | None = None
        self._threshold: float = 0.0
        self._version: str | None = None
        self._loaded = False

        if ort is None:
            logger.warning("onnxruntime not installed")
            return

        model_path = Path(model_dir)
        ae_path = model_path / AE_FILENAME
        rf_path = model_path / RF_FILENAME
        if_path = model_path / IF_FILENAME
        scaler_path = model_path / SCALER_FILENAME
        threshold_path = model_path / THRESHOLD_FILENAME

        required = [ae_path, rf_path, if_path, scaler_path, threshold_path]
        if not all(p.exists() for p in required):
            return

        try:
            opts = ort.SessionOptions()
            opts.inter_op_num_threads = 1
            opts.intra_op_num_threads = 1

            self._ae_session = ort.InferenceSession(str(ae_path), opts)
            self._rf_session = ort.InferenceSession(str(rf_path), opts)
            self._if_session = ort.InferenceSession(str(if_path), opts)

            self._scaler = FeatureScaler.load_json(scaler_path, FEATURE_ORDER)

            threshold_data = json.loads(threshold_path.read_text())
            self._threshold = float(threshold_data["threshold"])

            models = {"ae": ae_path, "rf": rf_path, "if": if_path}
            self._version = " ".join(
                f"{name}:{compute_model_version(path)}" for name, path in models.items()
            )

            self._loaded = True
            logger.info("Loaded 3 ONNX models from %s", model_dir)
        except Exception:
            logger.exception("Failed to load ONNX models from %s", model_dir)

    @property
    def is_loaded(self) -> bool:
        """
        Whether all 3 models are loaded and ready for inference
        """
        return self._loaded

    @property
    def threshold(self) -> float:
        """
        Autoencoder anomaly detection threshold
        """
        return self._threshold

    @property
    def version(self) -> str | None:
        """
        Versions of the three loaded models, as the metadata of their
        training has them
        """
        return self._version

    def predict(self, batch: np.ndarray) -> dict[str, list[float]] | None:
        """
        Run all 3 models on a batch of feature vectors

        Returns per-model raw scores for ensemble fusion, or None
        if models are not loaded
        """
        if not self._loaded:
            return None

        ae_input = self._scaler.transform(batch)  # type: ignore[union-attr]
        ae_reconstructed = self._ae_session.run(  # type: ignore[union-attr]
            None, {"features": ae_input})[0]
        ae_errors = np.mean((ae_input - ae_reconstructed)**2, axis = 1)

        rf_result = self._rf_session.run(  # type: ignore[union-attr]
            None, {"features": batch})
        rf_proba = self._extract_rf_proba(rf_result[1])

        if_scores_raw = self._if_session.run(  # type: ignore[union-attr]
            None, {"features": batch})[1].flatten()

        return {
            "ae": ae_errors.tolist(),
            "rf": rf_proba.tolist(),
            "if": if_scores_raw.tolist(),
        }

    @staticmethod
    def _extract_rf_proba(ort_output: list[Any] | np.ndarray) -> np.ndarray:
        """
        Extract attack probability from skl2onnx RF output format

        skl2onnx outputs a list of dicts [{0: p0, 1: p1}, ...] for
        probability output
        """
        if isinstance(ort_output, np.ndarray):
            if ort_output.ndim == 2 and ort_output.shape[1] >= 2:
                return ort_output[:, 1].astype(np.float32)
            return ort_output.flatten().astype(np.float32)

        proba = []
        for row in ort_output:
            if isinstance(row, dict):
                proba.append(float(row.get(1, 0.0)))
            else:
                proba.append(float(row))
        return np.array(proba, dtype = np.float32)
