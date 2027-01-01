"""
©AngelaMos | 2026
scaler.py

Feature scaler with JSON persistence for the autoencoder
preprocessing stage

The reconstruction error is a mean over all features, so each
of them has to come in a comparable unit. FeatureScaler takes
the logarithm of UNBOUNDED_FEATURES, because sizes, counts,
and durations differ by orders of magnitude between ordinary
clients, then subtracts the mean and divides by the standard
deviation. A deviation below MIN_DEVIATION counts as
MIN_DEVIATION: a flag that normal traffic never sets has a
deviation of 0, and has to stand out when a request sets it.
Provides fit, transform, fit_transform, and
inverse_transform mirroring the sklearn API. save_json
serializes the parameters to a human-readable JSON file
(avoiding pickle for security and portability), and load_json
reconstructs a fitted scaler from that file with optional
feature ordering validation against expected_feature_names.
Only the autoencoder uses this scaler since tree-based
models (random forest, isolation forest) are
scale-invariant

Connects to:
  core/features/
    mappings           - FEATURE_ORDER, UNBOUNDED_FEATURES
  ml/train_autoencoder - fitted during AE training
  ml/orchestrator      - scaler.json saved alongside models
  core/detection/
    inference          - loaded at inference time for AE
                         input normalization
"""

import json
from pathlib import Path

import numpy as np

from app.core.features.mappings import FEATURE_ORDER, UNBOUNDED_FEATURES


MIN_DEVIATION = 0.1


class FeatureScaler:
    """
    Log and standard score scaler persisted as JSON (not pickle)

    Used only for autoencoder input: tree models are scale-invariant
    """
    def __init__(self) -> None:
        self._log_features = UNBOUNDED_FEATURES
        self._center: np.ndarray | None = None
        self._scale: np.ndarray | None = None

    @property
    def n_features(self) -> int:
        """
        Number of features the scaler was fitted on.
        """
        center, _ = self._parameters()
        return len(center)

    def fit(self, X: np.ndarray) -> FeatureScaler:
        """
        Fit the scaler on training data.
        """
        logged = self._log(X)
        self._center = logged.mean(axis = 0)
        self._scale = np.maximum(logged.std(axis = 0), MIN_DEVIATION)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """
        Transform features using the fitted scaler parameters.
        """
        center, scale = self._parameters()
        scaled: np.ndarray = (self._log(X) - center) / scale
        return scaled.astype(np.float32)

    def inverse_transform(self, X: np.ndarray) -> np.ndarray:
        """
        Reverse the scaling transformation.
        """
        center, scale = self._parameters()
        restored: np.ndarray = X * scale + center
        columns = self._log_columns()
        logged = restored[:, columns]
        restored[:, columns] = np.sign(logged) * np.expm1(np.abs(logged))
        return restored.astype(np.float32)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        """
        Fit and transform in one step.
        """
        self.fit(X)
        return self.transform(X)

    def save_json(
        self,
        path: Path | str,
        feature_names: list[str] | None = None,
    ) -> None:
        """
        Serialize scaler parameters to a human-readable JSON file.
        """
        center, scale = self._parameters()
        data: dict[str,
                   object] = {
                       "center": center.tolist(),
                       "scale": scale.tolist(),
                       "log_features": self._log_features,
                       "n_features": len(center),
                   }
        if feature_names is not None:
            data["feature_names"] = feature_names
        Path(path).write_text(json.dumps(data, indent = 2), encoding = "utf-8")

    @classmethod
    def load_json(
        cls,
        path: Path | str,
        expected_feature_names: list[str] | None = None,
    ) -> FeatureScaler:
        """
        Reconstruct a fitted scaler from a JSON file.
        """
        data = json.loads(Path(path).read_text(encoding = "utf-8"))

        stored_names = data.get("feature_names")
        if (expected_feature_names is not None and stored_names is not None
                and stored_names != expected_feature_names):
            raise ValueError(
                "Feature ordering mismatch between trained "
                "scaler and current FEATURE_ORDER"
            )

        scaler = cls()
        scaler._log_features = data.get("log_features", [])
        scaler._center = np.array(data["center"], dtype = np.float64)
        scaler._scale = np.array(data["scale"], dtype = np.float64)
        return scaler

    def _parameters(self) -> tuple[np.ndarray, np.ndarray]:
        """
        Mean and divisor of each feature
        """
        if self._center is None or self._scale is None:
            raise RuntimeError("Scaler has not been fitted")
        return self._center, self._scale

    def _log_columns(self) -> list[int]:
        """
        Positions of the features that are scaled by their logarithm
        """
        return [FEATURE_ORDER.index(name) for name in self._log_features]

    def _log(self, X: np.ndarray) -> np.ndarray:
        """
        Copy of X with unbounded features replaced by their signed log1p
        """
        logged = X.astype(np.float64)
        columns = self._log_columns()
        values = logged[:, columns]
        logged[:, columns] = np.sign(values) * np.log1p(np.abs(values))
        return logged
