"""add monitoring worker fields

Revision ID: e4a9c3b17f2d
Revises: d8f2a1c49e7b
Create Date: 2026-11-29 21:20:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "e4a9c3b17f2d"
down_revision: Union[str, None] = "d8f2a1c49e7b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("monitoring_subscriptions")}
    existing_idx = {idx["name"] for idx in inspector.get_indexes("monitoring_subscriptions")}

    if "pending_new_fingerprints" not in existing_cols:
        op.add_column(
            "monitoring_subscriptions",
            sa.Column(
                "pending_new_fingerprints",
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            ),
        )
    if "retry_count" not in existing_cols:
        op.add_column(
            "monitoring_subscriptions",
            sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
        )
    if "processing_locked_by" not in existing_cols:
        op.add_column(
            "monitoring_subscriptions",
            sa.Column("processing_locked_by", sa.String(length=128), nullable=True),
        )
    if "processing_locked_until" not in existing_cols:
        op.add_column(
            "monitoring_subscriptions",
            sa.Column("processing_locked_until", sa.DateTime(timezone=True), nullable=True),
        )
    if "ix_monitoring_subscriptions_processing_locked_until" not in existing_idx:
        op.create_index(
            "ix_monitoring_subscriptions_processing_locked_until",
            "monitoring_subscriptions",
            ["processing_locked_until"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("monitoring_subscriptions")}
    existing_idx = {idx["name"] for idx in inspector.get_indexes("monitoring_subscriptions")}

    if "ix_monitoring_subscriptions_processing_locked_until" in existing_idx:
        op.drop_index(
            "ix_monitoring_subscriptions_processing_locked_until",
            table_name="monitoring_subscriptions",
        )
    if "processing_locked_until" in existing_cols:
        op.drop_column("monitoring_subscriptions", "processing_locked_until")
    if "processing_locked_by" in existing_cols:
        op.drop_column("monitoring_subscriptions", "processing_locked_by")
    if "retry_count" in existing_cols:
        op.drop_column("monitoring_subscriptions", "retry_count")
    if "pending_new_fingerprints" in existing_cols:
        op.drop_column("monitoring_subscriptions", "pending_new_fingerprints")
