"""
©AngelaMos | 2026
model_metadata.py

SQLModel table tracking ML model versions, training
metrics, and deployment status

ModelMetadata stores model_type, version, training_samples,
metrics (JSON), artifact_path, is_active flag, optional
mlflow_run_id, threshold, and notes. The ensemble has a row
like its models, with ENSEMBLE as the type. A unique partial
index on model_type filtered by is_active=TRUE allows one
deployed version per type

Connects to:
  models/base            - inherits TimestampedModel
  services/model_service - queried for /models/status
  ml/metadata            - save_model_metadata writes the
                            rows of new models
"""

from sqlalchemy import Column, Index, JSON, text
from sqlmodel import Field

from app.models.base import TimestampedModel


ENSEMBLE = "ensemble"


class ModelMetadata(TimestampedModel, table = True):
    """
    Tracks ML model versions, training metrics, and deployment status
    """

    __tablename__ = "model_metadata"
    __table_args__ = (
        Index(
            "idx_model_metadata_active",
            "model_type",
            unique = True,
            postgresql_where = text("is_active = TRUE"),
            sqlite_where = text("is_active = TRUE"),
        ),
    )

    model_type: str = Field(max_length = 30)
    version: str = Field(max_length = 64)
    training_samples: int
    metrics: dict[str, object] = Field(sa_column = Column(JSON, nullable = False))
    artifact_path: str
    is_active: bool = Field(default = False)
    mlflow_run_id: str | None = Field(default = None, max_length = 64)
    threshold: float | None = Field(default = None)
    notes: str | None = Field(default = None)
