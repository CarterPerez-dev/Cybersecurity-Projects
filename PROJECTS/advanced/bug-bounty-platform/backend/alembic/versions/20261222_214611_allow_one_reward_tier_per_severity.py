"""
©AngelaMos | 2026
allow one reward tier per severity

Revision ID: cdbc697830c5
Revises: 9a49dcc85ce6
Create Date: 2026-12-22 21:46:11.284930
"""
from typing import Sequence, Union

from alembic import op


revision: str = 'cdbc697830c5'
down_revision: Union[str, None] = '9a49dcc85ce6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """
    Keep the tier of each severity that the company has entered last
    """
    op.execute(
        """
        DELETE FROM reward_tiers older USING reward_tiers newer
        WHERE older.program_id = newer.program_id
            AND older.severity = newer.severity
            AND (older.created_at, older.id) < (newer.created_at, newer.id)
        """
    )
    op.create_unique_constraint(
        op.f('uq_reward_tiers_program_id'),
        'reward_tiers',
        ['program_id',
         'severity']
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f('uq_reward_tiers_program_id'),
        'reward_tiers',
        type_ = 'unique'
    )
