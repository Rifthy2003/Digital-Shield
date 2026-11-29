"""add_alert_dedupe_and_lifecycle

Revision ID: a4c9e1b23d5f
Revises: f3b7d2a84c1e
Create Date: 2026-11-29 11:20:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a4c9e1b23d5f"
down_revision: Union[str, None] = "f3b7d2a84c1e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("alerts")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("alerts")}

    with op.batch_alter_table("alerts") as batch_op:
        if "dedupe_key" not in existing_cols:
            batch_op.add_column(sa.Column("dedupe_key", sa.String(length=128), nullable=True))
        if "action_url" not in existing_cols:
            batch_op.add_column(sa.Column("action_url", sa.String(length=255), nullable=True))
        if "details" not in existing_cols:
            batch_op.add_column(sa.Column("details", sa.JSON(), nullable=False, server_default=sa.text("'{}'")))
        if "last_seen_at" not in existing_cols:
            batch_op.add_column(sa.Column("last_seen_at", sa.DateTime(), nullable=True))
        if "resolved_at" not in existing_cols:
            batch_op.add_column(sa.Column("resolved_at", sa.DateTime(), nullable=True))

    if "last_seen_at" not in existing_cols:
        op.execute("UPDATE alerts SET last_seen_at = created_at WHERE last_seen_at IS NULL")
        with op.batch_alter_table("alerts") as batch_op:
            batch_op.alter_column("last_seen_at", existing_type=sa.DateTime(), nullable=False)

    if "ix_alerts_dedupe_key" not in existing_indexes:
        op.create_index("ix_alerts_dedupe_key", "alerts", ["dedupe_key"], unique=False)
    if "ix_alerts_user_resolved_created" not in existing_indexes:
        op.create_index(
            "ix_alerts_user_resolved_created",
            "alerts",
            ["user_id", "is_resolved", "created_at"],
            unique=False,
        )
    if "uq_alerts_active_dedupe" not in existing_indexes:
        op.create_index(
            "uq_alerts_active_dedupe",
            "alerts",
            ["user_id", "dedupe_key"],
            unique=True,
            sqlite_where=sa.text("is_resolved = 0 AND dedupe_key IS NOT NULL"),
            postgresql_where=sa.text("is_resolved IS FALSE AND dedupe_key IS NOT NULL"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("alerts")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("alerts")}

    for idx_name in ("uq_alerts_active_dedupe", "ix_alerts_user_resolved_created", "ix_alerts_dedupe_key"):
        if idx_name in existing_indexes:
            op.drop_index(idx_name, table_name="alerts")

    cols_to_drop = [
        c for c in ("resolved_at", "last_seen_at", "details", "action_url", "dedupe_key") if c in existing_cols
    ]
    if cols_to_drop:
        with op.batch_alter_table("alerts") as batch_op:
            for col_name in cols_to_drop:
                batch_op.drop_column(col_name)
