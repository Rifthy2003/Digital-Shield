"""add acknowledged_breach_fingerprints

Revision ID: f1b4d8e29a3c
Revises: e4a9c3b17f2d
Create Date: 2026-11-29 21:35:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f1b4d8e29a3c"
down_revision: Union[str, None] = "e4a9c3b17f2d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("monitoring_subscriptions")}

    if "acknowledged_breach_fingerprints" not in existing_cols:
        op.add_column(
            "monitoring_subscriptions",
            sa.Column(
                "acknowledged_breach_fingerprints",
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("monitoring_subscriptions")}

    if "acknowledged_breach_fingerprints" in existing_cols:
        op.drop_column("monitoring_subscriptions", "acknowledged_breach_fingerprints")
