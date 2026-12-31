"""
©AngelaMos | 2026
test_config_ml.py

Tests ML-related settings defaults for ensemble weights,
model paths, and MLflow tracking URI, and how settings are
read from the environment

Validates that ensemble weights (AE + RF + IF) sum to exactly
1.0 and default to the weights the ensemble uses on its own,
that weights from the environment reach ensemble_weights and
are refused if they do not sum to 1.0, that a .env file may
hold variables for other containers, model_dir defaults to
'data/models', ae_threshold_percentile defaults to 99.5,
training_threads is at least 1, and mlflow_tracking_uri
defaults to 'sqlite:///mlruns/mlflow.db'

Connects to:
  app/config              - Settings pydantic-settings model
  core/detection/ensemble - DEFAULT_ENSEMBLE_WEIGHTS
"""

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import Settings, settings
from app.core.detection.ensemble import DEFAULT_ENSEMBLE_WEIGHTS


def test_default_ensemble_weights_sum_to_one() -> None:
    """
    AE + RF + IF ensemble weights sum to exactly 1.0
    """
    assert abs(sum(settings.ensemble_weights.values()) - 1.0) < 1e-6
    assert settings.ensemble_weights == DEFAULT_ENSEMBLE_WEIGHTS


def test_ensemble_weights_come_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The three weight variables are read, and have to add up
    """
    monkeypatch.setenv("ENSEMBLE_WEIGHT_AE", "0.2")
    monkeypatch.setenv("ENSEMBLE_WEIGHT_RF", "0.5")
    with pytest.raises(ValidationError, match = "must sum to 1.0"):
        Settings()

    monkeypatch.setenv("ENSEMBLE_WEIGHT_IF", "0.3")
    assert Settings().ensemble_weights == {"ae": 0.2, "rf": 0.5, "if": 0.3}


def test_env_file_may_hold_variables_for_other_containers(tmp_path: Path) -> None:
    """
    The .env file is shared with Compose, so unknown names are not an error
    """
    env_file = tmp_path / ".env"
    env_file.write_text("POSTGRES_HOST_PORT=16969\nBATCH_SIZE=64\n")

    assert Settings(_env_file = env_file).batch_size == 64


def test_default_model_dir() -> None:
    """
    Default model artifact directory is data/models
    """
    assert settings.model_dir == "data/models"


def test_default_ae_threshold_percentile() -> None:
    """
    Default autoencoder threshold percentile is 99.5
    """
    assert settings.ae_threshold_percentile == 99.5


def test_training_needs_at_least_one_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Zero would be an error of the libraries in the middle of a training
    """
    monkeypatch.setenv("TRAINING_THREADS", "0")
    with pytest.raises(ValidationError, match = "training_threads"):
        Settings()

    monkeypatch.setenv("TRAINING_THREADS", "2")
    assert Settings().training_threads == 2


def test_default_mlflow_tracking_uri() -> None:
    """
    Default MLflow tracking URI uses a local SQLite store, next to the files
    of the runs
    """
    assert settings.mlflow_tracking_uri == "sqlite:///mlruns/mlflow.db"
