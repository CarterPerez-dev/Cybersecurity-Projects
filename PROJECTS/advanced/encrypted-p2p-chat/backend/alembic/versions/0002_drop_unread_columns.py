"""
©AngelaMos | 2026
0002_drop_unread_columns.py

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op


revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """
    Drop three columns that nothing reads
    """
    op.drop_column("users", "is_verified")
    op.drop_column("credentials", "device_name")
    op.drop_column("signed_prekeys", "expires_at")


def downgrade() -> None:
    """
    Add the three columns again, without what was in them
    """
    op.add_column(
        "signed_prekeys",
        sa.Column("expires_at",
                  sa.DateTime(timezone = True),
                  nullable = True),
    )
    op.add_column(
        "credentials",
        sa.Column("device_name",
                  sa.String(100),
                  nullable = True),
    )
    op.add_column(
        "users",
        sa.Column(
            "is_verified",
            sa.Boolean(),
            server_default = sa.false(),
            nullable = False,
        ),
    )
