"""
©AngelaMos | 2026
refuse a bounty range that ends below its start

Revision ID: 177de835a62a
Revises: 5654448f6665
Create Date: 2026-12-28 13:44:05.819236
"""
from typing import Sequence, Union

from alembic import op


revision: str = '177de835a62a'
down_revision: Union[str, None] = '5654448f6665'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """
    Keep the minimum that a company has promised, and raise a maximum below it
    """
    op.execute(
        'UPDATE reward_tiers SET max_bounty = min_bounty WHERE max_bounty < min_bounty'
    )
    op.create_check_constraint(
        op.f('ck_reward_tiers_bounty_range'),
        'reward_tiers',
        'max_bounty >= min_bounty'
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f('ck_reward_tiers_bounty_range'),
        'reward_tiers',
        type_ = 'check'
    )
