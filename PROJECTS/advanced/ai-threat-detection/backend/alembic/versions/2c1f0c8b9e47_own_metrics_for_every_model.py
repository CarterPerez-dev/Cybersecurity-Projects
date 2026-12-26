"""
©AngelaMos | 2026
own metrics for every model

Each model had the metrics of the whole ensemble and the
threshold of the autoencoder. Nobody measured the models
alone, so their metrics stay empty until the next training

Revision ID: 2c1f0c8b9e47
Revises: 7be69f47c102
Create Date: 2026-12-26 15:40:08.511902
"""

from typing import Sequence, Union

from alembic import op

revision: str = "2c1f0c8b9e47"
down_revision: Union[str, None] = "7be69f47c102"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE model_metadata SET metrics = '{}'")
    op.execute(
        "UPDATE model_metadata SET threshold = NULL WHERE model_type <> 'autoencoder'"
    )


def downgrade() -> None:
    pass
