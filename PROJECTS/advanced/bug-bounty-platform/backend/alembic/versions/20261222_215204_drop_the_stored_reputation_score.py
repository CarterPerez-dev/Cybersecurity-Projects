"""
©AngelaMos | 2026
drop the stored reputation score

Revision ID: 69d39f7c655d
Revises: cdbc697830c5
Create Date: 2026-12-22 21:52:04.731166
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '69d39f7c655d'
down_revision: Union[str, None] = 'cdbc697830c5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column('users', 'reputation_score')


def downgrade() -> None:
    op.add_column('users', sa.Column('reputation_score', sa.Integer(), nullable = True))
    op.execute('UPDATE users SET reputation_score = 0')
    op.alter_column('users', 'reputation_score', nullable = False)
