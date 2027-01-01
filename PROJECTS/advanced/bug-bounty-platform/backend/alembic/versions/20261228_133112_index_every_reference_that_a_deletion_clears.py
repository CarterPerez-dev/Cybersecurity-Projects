"""
©AngelaMos | 2026
index every reference that a deletion clears

Revision ID: 5654448f6665
Revises: 69d39f7c655d
Create Date: 2026-12-28 13:31:12.507418
"""
from typing import Sequence, Union

from alembic import op


revision: str = '5654448f6665'
down_revision: Union[str, None] = '69d39f7c655d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        op.f('ix_reports_duplicate_of_id'),
        'reports',
        ['duplicate_of_id'],
        unique = False
    )
    op.create_index(
        op.f('ix_attachments_comment_id'),
        'attachments',
        ['comment_id'],
        unique = False
    )


def downgrade() -> None:
    op.drop_index(op.f('ix_attachments_comment_id'), table_name = 'attachments')
    op.drop_index(op.f('ix_reports_duplicate_of_id'), table_name = 'reports')
