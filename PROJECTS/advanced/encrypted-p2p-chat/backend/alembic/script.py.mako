"""
©AngelaMos | ${create_date.year}
${message}

Revision ID: ${up_revision}
Revises: ${down_revision | comma,n}
"""

from collections.abc import Sequence

import sqlalchemy as sa
import sqlmodel
from alembic import op
${imports if imports else ""}

revision: str = ${repr(up_revision)}
down_revision: str | Sequence[str] | None = ${repr(down_revision)}
branch_labels: str | Sequence[str] | None = ${repr(branch_labels)}
depends_on: str | Sequence[str] | None = ${repr(depends_on)}


def upgrade() -> None:
    """
    Apply this revision
    """
    ${upgrades if upgrades else "pass"}


def downgrade() -> None:
    """
    Undo this revision
    """
    ${downgrades if downgrades else "pass"}
