"""
©AngelaMos | 2026
one active version per model

An adopted database can have this index without the unique
constraint, and more than one active version of a model. The
newest one stays active

Revision ID: f9cb9c6c00d3
Revises: 65c8ac60f6f6
Create Date: 2026-12-25 22:05:12.402117
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f9cb9c6c00d3"
down_revision: Union[str, None] = "65c8ac60f6f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        UPDATE model_metadata SET is_active = FALSE
        WHERE is_active AND EXISTS (
            SELECT 1 FROM model_metadata AS newer
            WHERE newer.is_active
            AND newer.model_type = model_metadata.model_type
            AND (newer.created_at, newer.id)
                > (model_metadata.created_at, model_metadata.id)
        )
        """
    )
    op.drop_index("idx_model_metadata_active", table_name="model_metadata")
    op.create_index(
        "idx_model_metadata_active",
        "model_metadata",
        ["model_type"],
        unique=True,
        postgresql_where=sa.text("is_active = TRUE"),
        sqlite_where=sa.text("is_active = TRUE"),
    )


def downgrade() -> None:
    pass
