"""
©AngelaMos | 2026
metadata.py

Model metadata persistence for tracking trained model
versions and deployment status

compute_model_version produces a 12-char hex version from
the SHA-256 of an ONNX artifact file. save_model_metadata
deactivates the versions in use and inserts one
ModelMetadata row for the ensemble and one for each of
MODEL_TYPES (ae.onnx -> autoencoder, rf.onnx ->
random_forest, if.onnx -> isolation_forest). Every row has
the metrics that were measured for it alone, and only the
autoencoder has a threshold. The version of the ensemble is
a hash of the versions of its models

Connects to:
  models/model_metadata - ModelMetadata ORM model
  ml/validation         - ValidationResult with the metrics
  cli/main              - called from _write_metadata
  api/models_api        - called after retrain
  core/detection/
    inference           - compute_model_version for the models
                           it has loaded
"""

import hashlib
import logging
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import col

from app.models.model_metadata import ENSEMBLE, ModelMetadata

if TYPE_CHECKING:
    from ml.validation import ValidationResult


logger = logging.getLogger(__name__)

AUTOENCODER = "autoencoder"

MODEL_TYPES: dict[str,
                  str] = {
                      "ae.onnx": AUTOENCODER,
                      "rf.onnx": "random_forest",
                      "if.onnx": "isolation_forest",
                  }

VERSION_HASH_LENGTH = 12


def _version_of(content: bytes) -> str:
    """
    First hex digits of a SHA-256 hash
    """
    return hashlib.sha256(content).hexdigest()[: VERSION_HASH_LENGTH]


def compute_model_version(artifact_path: Path) -> str:
    """
    Compute a 12-char hex version string from the SHA-256 hash of a file
    """
    return _version_of(artifact_path.read_bytes())


async def save_model_metadata(
    session: AsyncSession,
    model_dir: Path,
    training_samples: int,
    validation: ValidationResult | None = None,
    mlflow_run_id: str | None = None,
    ae_threshold: float | None = None,
) -> list[ModelMetadata]:
    """
    Persist metadata for the ensemble and its 3 models, deactivating the
    versions that were in use
    """
    ensemble_metrics: dict[str, Any] = asdict(validation) if validation else {}
    model_metrics = ensemble_metrics.pop("model_metrics", {})

    models = [
        ModelMetadata(
            model_type = model_type,
            version = compute_model_version(model_dir / filename),
            training_samples = training_samples,
            metrics = model_metrics.get(Path(filename).stem,
                                        {}),
            artifact_path = str(model_dir / filename),
            is_active = True,
            mlflow_run_id = mlflow_run_id,
            threshold = ae_threshold if model_type == AUTOENCODER else None,
        ) for filename, model_type in MODEL_TYPES.items()
    ]
    ensemble = ModelMetadata(
        model_type = ENSEMBLE,
        version = _version_of("".join(model.version for model in models).encode()),
        training_samples = training_samples,
        metrics = ensemble_metrics,
        artifact_path = str(model_dir),
        is_active = True,
        mlflow_run_id = mlflow_run_id,
    )
    rows = [ensemble, *models]

    await session.execute(
        update(ModelMetadata).where(col(ModelMetadata.is_active)
                                    ).values(is_active = False)
    )
    session.add_all(rows)
    await session.commit()

    logger.info(
        "Saved metadata for %d models (samples=%d)",
        len(models),
        training_samples,
    )

    return rows
