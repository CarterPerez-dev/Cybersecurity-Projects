"""
©AngelaMos | 2026
add company role

Revision ID: e545fc706f26
Revises: de05481ca143
Create Date: 2026-12-22 18:30:12.418205
"""
from typing import Sequence, Union

from alembic import op


revision: str = 'e545fc706f26'
down_revision: Union[str, None] = 'de05481ca143'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TYPE userrole ADD VALUE IF NOT EXISTS 'company' BEFORE 'admin'")


def downgrade() -> None:
    op.execute("UPDATE users SET role = 'user' WHERE role = 'company'")
    op.execute('ALTER TYPE userrole RENAME TO userrole_with_company')
    op.execute("CREATE TYPE userrole AS ENUM ('unknown', 'user', 'admin')")
    op.execute(
        'ALTER TABLE users ALTER COLUMN role TYPE userrole USING role::text::userrole'
    )
    op.execute('DROP TYPE userrole_with_company')
