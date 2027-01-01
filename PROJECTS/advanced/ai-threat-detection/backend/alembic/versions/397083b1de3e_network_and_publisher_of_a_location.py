"""
©AngelaMos | 2026
network and publisher of a location

Every location that exists comes from GeoLite2 City, which
MaxMind publishes. Names of countries and the networks of the
addresses were not looked up for these events

Revision ID: 397083b1de3e
Revises: 2c1f0c8b9e47
Create Date: 2026-12-26 16:02:58.274310
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel

revision: str = "397083b1de3e"
down_revision: Union[str, None] = "2c1f0c8b9e47"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for column, column_type in (
        ("geo_country_name", sqlmodel.sql.sqltypes.AutoString()),
        ("geo_asn", sa.BigInteger()),
        ("geo_org", sqlmodel.sql.sqltypes.AutoString()),
        ("geo_source", sqlmodel.sql.sqltypes.AutoString(length=20)),
    ):
        op.add_column("threat_events", sa.Column(column, column_type, nullable=True))
    op.execute(
        """
        UPDATE threat_events SET geo_source = 'MaxMind'
        WHERE geo_country IS NOT NULL OR geo_lat IS NOT NULL
        """
    )


def downgrade() -> None:
    for column in ("geo_source", "geo_org", "geo_asn", "geo_country_name"):
        op.drop_column("threat_events", column)
