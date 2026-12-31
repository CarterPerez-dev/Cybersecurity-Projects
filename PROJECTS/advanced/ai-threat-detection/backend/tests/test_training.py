"""
©AngelaMos | 2026
test_training.py

Tests training functions for the autoencoder, random forest,
and isolation forest models

TestAutoencoderTraining validates train_autoencoder returns
model/threshold/scaler/history, threshold is positive,
history has correct epoch count, the threshold is the asked
percentile of the errors on the validation data, which the
scaler does not know, training ends when the validation data
show no progress for as long as its patience lasts, and
returned model is in eval mode.
TestRandomForestTraining validates model/metrics return,
predict_proba availability, required metric keys (f1,
pr_auc, accuracy, precision, recall), probability range,
metric value range, and that the metrics are about the
validation data. TestIsolationForestTraining
validates model return, score_samples availability,
n_samples metric, and normal/outlier score separation

Connects to:
  ml/train_autoencoder  - train_autoencoder
  ml/train_classifiers  - train_random_forest,
                          train_isolation_forest
  ml/scaler             - FeatureScaler
"""

import numpy as np
import pytest
import torch

from ml.scaler import FeatureScaler
from ml.train_autoencoder import train_autoencoder
from ml.train_classifiers import train_isolation_forest, train_random_forest


LabeledData = tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]


class TestAutoencoderTraining:
    """
    Test what the training of the autoencoder returns
    """
    @pytest.fixture
    def normal_data(self) -> tuple[np.ndarray, np.ndarray]:
        """
        Clipped 35-dimensional float32 data representing normal traffic, 250
        samples to learn from and 50 for validation
        """
        rng = np.random.default_rng(42)
        X = (rng.standard_normal((300, 35)) * 0.3 + 0.5).astype(np.float32).clip(0, 1)
        return X[: 250], X[250 :]

    def test_returns_model_and_threshold(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        Training returns model, threshold, scaler, and history keys
        """
        result = train_autoencoder(*normal_data, epochs = 5, batch_size = 32)
        assert "model" in result
        assert "threshold" in result
        assert "scaler" in result
        assert "history" in result

    def test_threshold_is_positive(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        Computed reconstruction error threshold is a positive value
        """
        result = train_autoencoder(*normal_data, epochs = 5, batch_size = 32)
        assert result["threshold"] > 0.0

    def test_history_has_train_loss(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        Training history includes one train_loss entry per epoch
        """
        result = train_autoencoder(*normal_data, epochs = 5, batch_size = 32)
        assert "train_loss" in result["history"]
        assert len(result["history"]["train_loss"]) == 5

    @pytest.mark.parametrize("percentile", [50.0, 99.0])
    def test_threshold_is_measured_on_the_validation_data(
        self,
        percentile: float,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        The errors on data the model has learned are smaller, and a threshold
        among those would call ordinary traffic anomalous
        """
        _, X_val = normal_data
        result = train_autoencoder(
            *normal_data,
            epochs = 3,
            batch_size = 32,
            percentile = percentile,
        )

        scaled = torch.from_numpy(result["scaler"].transform(X_val))
        errors = result["model"].compute_reconstruction_error(scaled).detach().numpy()
        assert result["threshold"] == pytest.approx(np.percentile(errors, percentile))

    def test_scaler_learns_from_the_training_data(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        What is unusual in the validation data stays unusual
        """
        X_train, X_val = normal_data
        result = train_autoencoder(X_train, X_val + 100, epochs = 1, batch_size = 32)

        expected = FeatureScaler().fit(X_train).transform(X_val)
        np.testing.assert_allclose(result["scaler"].transform(X_val), expected)

    @pytest.mark.parametrize(
        ("options",
         "patience"),
        [({},
          10),
         ({
             "patience": 3
         },
          3)],
        ids = ["default",
               "shorter"],
    )
    def test_training_stops_when_it_does_not_get_better(
        self,
        options: dict[str,
                      int],
        patience: int,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        It gives the model that many epochs to beat its best one on the
        validation data, and returns the best one
        """
        torch.manual_seed(7)
        result = train_autoencoder(
            *normal_data,
            epochs = 500,
            batch_size = 32,
            lr = 0.05,
            **options,
        )
        losses = result["history"]["val_loss"]
        assert len(losses) < 500
        assert len(losses) - 1 - int(np.argmin(losses)) == patience

        scaled = torch.from_numpy(result["scaler"].transform(normal_data[1]))
        errors = result["model"].compute_reconstruction_error(scaled)
        assert errors.mean().item() == pytest.approx(min(losses))

    def test_model_is_in_eval_mode(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
    ) -> None:
        """
        Returned model is in eval mode after training completes
        """
        result = train_autoencoder(*normal_data, epochs = 3, batch_size = 32)
        assert not result["model"].training

    @pytest.mark.parametrize("threads", [1, 2])
    def test_uses_the_threads_it_is_given(
        self,
        normal_data: tuple[np.ndarray,
                           np.ndarray],
        threads: int,
    ) -> None:
        """
        PyTorch would take every processor otherwise
        """
        train_autoencoder(*normal_data, epochs = 1, threads = threads)
        assert torch.get_num_threads() == threads


class TestRandomForestTraining:
    """
    Test what the training of the random forest returns
    """
    @pytest.fixture
    def labeled_data(self) -> LabeledData:
        """
        Four-hundred samples to learn from and eighty for validation, one in
        four of them an attack
        """
        rng = np.random.default_rng(42)
        X = rng.standard_normal((480, 35)).astype(np.float32)
        y = (np.arange(480) % 4 == 0).astype(np.int64)
        return X[: 400], y[: 400], X[400 :], y[400 :]

    def test_returns_model_and_metrics(self, labeled_data: LabeledData) -> None:
        """
        Training returns model and metrics dict
        """
        result = train_random_forest(*labeled_data)
        assert "model" in result
        assert "metrics" in result

    def test_model_has_predict_proba(self, labeled_data: LabeledData) -> None:
        """
        Trained model exposes predict_proba for probability scoring
        """
        result = train_random_forest(*labeled_data)
        assert hasattr(result["model"], "predict_proba")

    def test_metrics_contain_required_keys(self, labeled_data: LabeledData) -> None:
        """
        Metrics dict contains f1, pr_auc, accuracy, precision, and recall
        """
        result = train_random_forest(*labeled_data)
        for key in ("f1", "pr_auc", "accuracy", "precision", "recall"):
            assert key in result["metrics"]

    def test_probabilities_in_valid_range(self, labeled_data: LabeledData) -> None:
        """
        Predicted probabilities are within the [0, 1] range
        """
        X_train, *_ = labeled_data
        result = train_random_forest(*labeled_data)
        proba = result["model"].predict_proba(X_train[: 10])
        assert proba.min() >= 0.0
        assert proba.max() <= 1.0

    def test_metrics_values_in_valid_range(self, labeled_data: LabeledData) -> None:
        """
        All metric values fall within [0, 1]
        """
        result = train_random_forest(*labeled_data)
        for value in result["metrics"].values():
            assert 0.0 <= value <= 1.0

    def test_metrics_are_measured_on_the_validation_data(
        self,
        labeled_data: LabeledData,
    ) -> None:
        """
        A model that has learned to tell the classes apart is right about every
        sample there, and about none if all of them have the wrong label
        """
        X_train, y_train, X_val, y_val = labeled_data
        X_train[:, 0], X_val[:, 0] = 10 * y_train, 10 * y_val

        right = train_random_forest(X_train, y_train, X_val, y_val)["metrics"]
        wrong = train_random_forest(X_train, y_train, X_val, 1 - y_val)["metrics"]

        assert (right["accuracy"], right["f1"]) == (1.0, 1.0)
        assert (wrong["accuracy"], wrong["f1"]) == (0.0, 0.0)


class TestIsolationForestTraining:
    """
    Test what the training of the isolation forest returns
    """
    @pytest.fixture
    def normal_data(self) -> np.ndarray:
        """
        Two-hundred samples of 35-dimensional standard normal float32 data
        """
        rng = np.random.default_rng(42)
        return rng.standard_normal((200, 35)).astype(np.float32)

    def test_returns_model(self, normal_data: np.ndarray) -> None:
        """
        Training returns a model key in the result dict
        """
        result = train_isolation_forest(normal_data)
        assert "model" in result

    def test_model_has_score_samples(self, normal_data: np.ndarray) -> None:
        """
        Trained model exposes score_samples for anomaly scoring
        """
        result = train_isolation_forest(normal_data)
        assert hasattr(result["model"], "score_samples")

    def test_returns_metrics_with_n_samples(self, normal_data: np.ndarray) -> None:
        """
        Metrics include n_samples matching the training set size
        """
        result = train_isolation_forest(normal_data)
        assert result["metrics"]["n_samples"] == 200

    def test_uses_the_threads_it_is_given(self, normal_data: np.ndarray) -> None:
        """
        Scikit-learn gets the number, for the trees of both forests
        """
        forest = train_isolation_forest(normal_data, threads = 2)["model"]
        assert forest.n_jobs == 2

        labels = (np.arange(len(normal_data)) % 2).astype(np.int64)
        data = (normal_data, labels, normal_data, labels)
        calibrated = train_random_forest(*data, n_estimators = 5, threads = 2)["model"]
        assert calibrated.estimator.n_jobs == 2

    def test_anomaly_scores_distinguish_normal_and_outlier(
        self,
        normal_data: np.ndarray
    ) -> None:
        """
        Normal training data scores higher than extreme outliers
        """
        result = train_isolation_forest(normal_data)
        model = result["model"]
        normal_scores = model.score_samples(normal_data[: 50])
        outlier_data = np.full((50, 35), 10.0, dtype = np.float32)
        outlier_scores = model.score_samples(outlier_data)
        assert normal_scores.mean() > outlier_scores.mean()
