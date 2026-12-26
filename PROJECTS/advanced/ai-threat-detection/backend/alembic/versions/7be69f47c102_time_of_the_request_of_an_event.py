"""
©AngelaMos | 2026
time of the request of an event

Events that exist get the time they were stored, which is
seconds after their request unless a backlog was read. Their
model_version holds a detection mode, which names no model

Revision ID: 7be69f47c102
Revises: bf84b7b505be
Create Date: 2026-12-25 23:55:17.096939
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "7be69f47c102"
down_revision: Union[str, None] = "bf84b7b505be"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "threat_events", sa.Column("requested_at", sa.DateTime(timezone=True))
    )
    op.execute(
        """
        UPDATE threat_events SET
            requested_at = created_at,
            model_version = NULLIF(NULLIF(model_version, 'hybrid'), 'rules')
        """
    )
    with op.batch_alter_table("threat_events") as table:
        table.alter_column("requested_at", nullable=False)

    op.drop_index("idx_threat_events_created_at", table_name="threat_events")
    op.create_index(
        "idx_threat_events_requested_at", "threat_events", ["requested_at"]
    )


def downgrade() -> None:
    op.create_index("idx_threat_events_created_at", "threat_events", ["created_at"])
    op.drop_index("idx_threat_events_requested_at", table_name="threat_events")
    op.drop_column("threat_events", "requested_at")
