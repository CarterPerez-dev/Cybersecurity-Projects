"""
©AngelaMos | 2026
store emails in lowercase

Revision ID: 9a49dcc85ce6
Revises: e545fc706f26
Create Date: 2026-12-22 18:46:30.907361
"""
from typing import Sequence, Union

from alembic import op
from alembic.util import CommandError
import sqlalchemy as sa


revision: str = '9a49dcc85ce6'
down_revision: Union[str, None] = 'e545fc706f26'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

users = sa.table('users', sa.column('email', sa.String()))


def upgrade() -> None:
    """
    Lowercase every address, or stop if that would make two accounts the same

    Merging them would pick one at random, and one of them may belong to somebody
    who registered a variant of another user's address on purpose
    """
    connection = op.get_bind()

    spellings: dict[str, list[str]] = {}
    for email in sorted(connection.scalars(sa.select(users.c.email))):
        spellings.setdefault(email.lower(), []).append(email)

    clashes = [', '.join(emails) for emails in spellings.values() if len(emails) > 1]
    if clashes:
        raise CommandError(
            'These accounts differ only by letter case: ' + '; '.join(clashes) +
            '. Find out which one is real, rename or delete the others, and try again'
        )

    for address, [email] in spellings.items():
        if email != address:
            connection.execute(
                users.update().where(users.c.email == email).values(email = address)
            )

    op.create_check_constraint(
        op.f('ck_users_email_lowercase'),
        'users',
        'email = lower(email)'
    )


def downgrade() -> None:
    op.drop_constraint(op.f('ck_users_email_lowercase'), 'users', type_ = 'check')
