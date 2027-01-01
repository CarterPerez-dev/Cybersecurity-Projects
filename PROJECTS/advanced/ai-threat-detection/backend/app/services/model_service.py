"""
©AngelaMos | 2026
model_service.py

Which trained models are in use, and what their training says
about them

get_active_models reads the active row of the ensemble and of
each model from model_metadata, the ensemble first. It returns
nothing before the first training

Connects to:
  models/model_metadata - ModelMetadata queries
  api/models_api        - called from GET /models/status
"""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import col

from app.models.model_metadata import ENSEMBLE, ModelMetadata


async def get_active_models(
    session: AsyncSession,
) -> list[dict[str,
               object]]:
    """
    Query all active model metadata records, the ensemble first
    """
    query = select(ModelMetadata).where(col(ModelMetadata.is_active))
    rows = sorted(
        (await session.execute(query)).scalars(),
        key = lambda row: (row.model_type != ENSEMBLE, row.model_type),
    )
    return [
        {
            "model_type": row.model_type,
            "version": row.version,
            "training_samples": row.training_samples,
            "metrics": row.metrics,
            "threshold": row.threshold,
        } for row in rows
    ]
