"""
©AngelaMos | 2026
query string and referer of an event

Revision ID: bf84b7b505be
Revises: f9cb9c6c00d3
Create Date: 2026-12-25 22:21:40.118352
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel

revision: str = "bf84b7b505be"
down_revision: Union[str, None] = "f9cb9c6c00d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for column in ("query_string", "referer"):
        op.add_column(
            "threat_events",
            sa.Column(
                column,
                sqlmodel.sql.sqltypes.AutoString(),
                server_default="",
                nullable=False,
            ),
        )


def downgrade() -> None:
    op.drop_column("threat_events", "referer")
    op.drop_column("threat_events", "query_string")
