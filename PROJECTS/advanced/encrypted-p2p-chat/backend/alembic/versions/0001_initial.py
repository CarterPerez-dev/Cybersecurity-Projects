"""
©AngelaMos | 2026
0001_initial.py

Revision ID: 0001
Revises:
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op


revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _timestamps() -> tuple[sa.Column, sa.Column]:
    return (
        sa.Column("created_at",
                  sa.DateTime(timezone = True),
                  nullable = False),
        sa.Column("updated_at",
                  sa.DateTime(timezone = True),
                  nullable = False),
    )


def _owner() -> tuple[sa.Column, sa.ForeignKeyConstraint]:
    return (
        sa.Column("user_id",
                  sa.Uuid(),
                  nullable = False),
        sa.ForeignKeyConstraint(["user_id"],
                                ["users.id"]),
    )


def _index(table: str, column: str, unique: bool = False) -> None:
    op.create_index(op.f(f"ix_{table}_{column}"), table, [column], unique = unique)


def upgrade() -> None:
    """
    Create accounts, passkeys, and the public half of every chat key
    """
    op.create_table(
        "users",
        sa.Column("id",
                  sa.Uuid(),
                  nullable = False),
        sa.Column("username",
                  sa.String(50),
                  nullable = False),
        sa.Column("display_name",
                  sa.String(100),
                  nullable = False),
        sa.Column("is_active",
                  sa.Boolean(),
                  nullable = False),
        sa.Column("is_verified",
                  sa.Boolean(),
                  nullable = False),
        sa.Column("webauthn_user_handle",
                  sa.LargeBinary(),
                  nullable = False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id"),
    )
    _index("users", "username", unique = True)

    op.create_table(
        "credentials",
        sa.Column("id",
                  sa.Integer(),
                  nullable = False),
        *_owner(),
        sa.Column("credential_id",
                  sa.String(512),
                  nullable = False),
        sa.Column("public_key",
                  sa.String(1024),
                  nullable = False),
        sa.Column("sign_count",
                  sa.Integer(),
                  nullable = False),
        sa.Column("aaguid",
                  sa.String(64),
                  nullable = True),
        sa.Column("backup_eligible",
                  sa.Boolean(),
                  nullable = False),
        sa.Column("backup_state",
                  sa.Boolean(),
                  nullable = False),
        sa.Column("attestation_type",
                  sa.String(50),
                  nullable = True),
        sa.Column("transports",
                  sa.String(200),
                  nullable = True),
        sa.Column("device_name",
                  sa.String(100),
                  nullable = True),
        sa.Column("last_used_at",
                  sa.DateTime(timezone = True),
                  nullable = True),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id"),
    )
    _index("credentials", "credential_id", unique = True)
    _index("credentials", "user_id")

    op.create_table(
        "identity_keys",
        sa.Column("id",
                  sa.Integer(),
                  nullable = False),
        *_owner(),
        sa.Column("public_key",
                  sa.String(64),
                  nullable = False),
        sa.Column("public_key_ed25519",
                  sa.String(64),
                  nullable = False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id"),
    )
    _index("identity_keys", "user_id", unique = True)

    op.create_table(
        "signed_prekeys",
        sa.Column("id",
                  sa.Integer(),
                  nullable = False),
        *_owner(),
        sa.Column("key_id",
                  sa.Integer(),
                  nullable = False),
        sa.Column("public_key",
                  sa.String(64),
                  nullable = False),
        sa.Column("signature",
                  sa.String(128),
                  nullable = False),
        sa.Column("is_active",
                  sa.Boolean(),
                  nullable = False),
        sa.Column("expires_at",
                  sa.DateTime(timezone = True),
                  nullable = True),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id"),
    )
    _index("signed_prekeys", "key_id")
    _index("signed_prekeys", "user_id")

    op.create_table(
        "one_time_prekeys",
        sa.Column("id",
                  sa.Integer(),
                  nullable = False),
        *_owner(),
        sa.Column("key_id",
                  sa.Integer(),
                  nullable = False),
        sa.Column("public_key",
                  sa.String(64),
                  nullable = False),
        sa.Column("is_used",
                  sa.Boolean(),
                  nullable = False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id"),
    )
    _index("one_time_prekeys", "is_used")
    _index("one_time_prekeys", "key_id")
    _index("one_time_prekeys", "user_id")


def downgrade() -> None:
    """
    Drop every table, dependents first
    """
    for table in (
            "one_time_prekeys",
            "signed_prekeys",
            "identity_keys",
            "credentials",
            "users",
    ):
        op.drop_table(table)
