"""
©AngelaMos | 2026
test_scaler.py

Tests the FeatureScaler normalization for fitting,
transform correctness, JSON round-trip, and error handling

Validates n_features is stored after fit, transform
preserves shape and float32 dtype, scaled features have mean
0 and deviation 1, a flag that training data never sets
stands out, mostly constant features are not left in raw
units, unbounded features count by their magnitude,
inverse_transform recovers original values within 1e-5,
save_json creates a valid JSON file with center/scale/
n_features keys, load_json round-trip produces identical
transform output within 1e-6, rejects another feature order,
and takes the log features from the file, transform before
fit raises RuntimeError, and fit_transform convenience method
works

Connects to:
  ml/scaler              - FeatureScaler
  core/features/mappings - FEATURE_ORDER, UNBOUNDED_FEATURES
"""

import json
from pathlib import Path

import numpy as np
import pytest

from app.core.features.mappings import FEATURE_ORDER, UNBOUNDED_FEATURES
from ml.scaler import FeatureScaler


@pytest.fixture
def sample_data() -> np.ndarray:
    """
    Two-hundred samples of 35-dimensional random float32 data
    """
    rng = np.random.default_rng(42)
    return rng.standard_normal((200, 35)).astype(np.float32)


class TestFeatureScaler:
    """
    Test how features are scaled, and that a scaler survives its JSON file
    """
    def test_fit_sets_n_features(self, sample_data: np.ndarray) -> None:
        """
        Fitting stores the number of input features
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        assert scaler.n_features == 35

    def test_transform_preserves_shape(self, sample_data: np.ndarray) -> None:
        """
        Transform output has the same shape as the input array
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        transformed = scaler.transform(sample_data)
        assert transformed.shape == sample_data.shape

    def test_transform_dtype_float32(self, sample_data: np.ndarray) -> None:
        """
        Transformed array dtype remains float32
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        transformed = scaler.transform(sample_data)
        assert transformed.dtype == np.float32

    def test_transformed_features_are_standardized(
        self,
        sample_data: np.ndarray
    ) -> None:
        """
        Each feature has mean 0 and standard deviation 1 after scaling
        """
        transformed = FeatureScaler().fit_transform(sample_data)
        np.testing.assert_allclose(transformed.mean(axis = 0), 0.0, atol = 1e-5)
        np.testing.assert_allclose(transformed.std(axis = 0), 1.0, atol = 1e-4)

    def test_flag_that_was_never_set_stands_out(self, sample_data: np.ndarray) -> None:
        """
        A flag that is 0 in all training data is far from normal once it is 1
        """
        flag = FEATURE_ORDER.index("has_attack_pattern")
        sample_data[:, flag] = 0.0
        scaler = FeatureScaler().fit(sample_data)

        request = sample_data[: 1].copy()
        assert scaler.transform(request)[0, flag] == 0.0
        request[0, flag] = 1.0
        assert scaler.transform(request)[0, flag] == pytest.approx(10.0)

    @pytest.mark.parametrize("name", ["status_code", "response_size", "req_count_1m"])
    def test_mostly_constant_feature_is_not_left_in_raw_units(self, name: str) -> None:
        """
        A column where most values are the same is scaled like any other, so it
        does not outweigh the other features by its unit
        """
        column = FEATURE_ORDER.index(name)
        data = np.zeros((200, 35), dtype = np.float32)
        data[:, column] = 200.0
        data[:: 10, column] = 404.0
        assert np.abs(FeatureScaler().fit_transform(data)).max() < 5.0

    @pytest.mark.parametrize("name", UNBOUNDED_FEATURES)
    def test_unbounded_feature_counts_by_magnitude(self, name: str) -> None:
        """
        Ten times as much is one step further, not ten times as far
        """
        column = FEATURE_ORDER.index(name)
        rng = np.random.default_rng(42)
        data = np.zeros((200, 35), dtype = np.float32)
        data[:, column] = rng.lognormal(5, 1.5, 200)
        scaler = FeatureScaler().fit(data)

        requests = np.zeros((4, 35), dtype = np.float32)
        requests[:, column] = [1e3, 1e4, 1e5, 1e6]
        steps = np.diff(scaler.transform(requests)[:, column])
        np.testing.assert_allclose(steps, steps[0], rtol = 0.01)

    def test_inverse_transform_recovers_original(self, sample_data: np.ndarray) -> None:
        """
        Inverse transform recovers the original values within floating-point tolerance
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        transformed = scaler.transform(sample_data)
        recovered = scaler.inverse_transform(transformed)
        np.testing.assert_allclose(recovered, sample_data, atol = 1e-5)

    def test_save_json_creates_file(
        self,
        sample_data: np.ndarray,
        tmp_path: Path
    ) -> None:
        """
        save_json writes a non-empty file to the given path
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        path = tmp_path / "scaler.json"
        scaler.save_json(path)
        assert path.exists()
        assert path.stat().st_size > 0

    def test_save_json_is_valid_json(
        self,
        sample_data: np.ndarray,
        tmp_path: Path
    ) -> None:
        """
        Saved JSON contains center, scale, and n_features keys
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        path = tmp_path / "scaler.json"
        scaler.save_json(path)
        data = json.loads(path.read_text())
        assert "center" in data
        assert "scale" in data
        assert "n_features" in data

    def test_load_json_round_trip(
        self,
        sample_data: np.ndarray,
        tmp_path: Path
    ) -> None:
        """
        Loading from JSON produces a scaler with identical transform output
        """
        scaler = FeatureScaler()
        scaler.fit(sample_data)
        path = tmp_path / "scaler.json"
        scaler.save_json(path)

        loaded = FeatureScaler.load_json(path)
        assert loaded.n_features == scaler.n_features

        original_out = scaler.transform(sample_data)
        loaded_out = loaded.transform(sample_data)
        np.testing.assert_allclose(original_out, loaded_out, atol = 1e-6)

    def test_load_json_rejects_another_feature_order(
        self,
        sample_data: np.ndarray,
        tmp_path: Path
    ) -> None:
        """
        A scaler fitted on columns in another order is not usable
        """
        path = tmp_path / "scaler.json"
        FeatureScaler().fit(sample_data).save_json(path, FEATURE_ORDER[::-1])
        with pytest.raises(ValueError, match = "Feature ordering mismatch"):
            FeatureScaler.load_json(path, FEATURE_ORDER)

    def test_file_decides_which_features_are_logged(self, tmp_path: Path) -> None:
        """
        A file that names no log features is applied without logarithms, so
        models keep the preprocessing they were trained with
        """
        path = tmp_path / "scaler.json"
        path.write_text(json.dumps({"center": [1.0] * 35, "scale": [2.0] * 35}))
        requests = np.full((1, 35), 9.0, dtype = np.float32)
        scaled = FeatureScaler.load_json(path).transform(requests)
        np.testing.assert_allclose(scaled, 4.0)

    def test_transform_before_fit_raises(self) -> None:
        """
        Calling transform before fit raises RuntimeError
        """
        scaler = FeatureScaler()
        with pytest.raises(RuntimeError):
            scaler.transform(np.zeros((5, 35), dtype = np.float32))

    def test_fit_transform_convenience(self, sample_data: np.ndarray) -> None:
        """
        fit_transform fits and transforms in one call
        """
        scaler = FeatureScaler()
        result = scaler.fit_transform(sample_data)
        assert result.shape == sample_data.shape
        assert scaler.n_features == 35
