"""add connected account health fields

Revision ID: a2c8e5f14b9d
Revises: f1b4d8e29a3c
Create Date: 2026-11-30 20:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "a2c8e5f14b9d"
down_revision: Union[str, None] = "f1b4d8e29a3c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    ca_cols = {c["name"] for c in inspector.get_columns("connected_accounts")}
    ca_idx = {i["name"] for i in inspector.get_indexes("connected_accounts")}

    if "health_status" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("health_status", sa.String(length=32), nullable=False, server_default="unknown"),
        )
    if "last_health_check_at" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("last_health_check_at", sa.DateTime(timezone=True), nullable=True),
        )
    if "last_successful_health_check_at" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("last_successful_health_check_at", sa.DateTime(timezone=True), nullable=True),
        )
    if "next_health_check_at" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("next_health_check_at", sa.DateTime(timezone=True), nullable=True),
        )
    if "last_refresh_status" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("last_refresh_status", sa.String(length=32), nullable=True),
        )
    if "last_error_code" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("last_error_code", sa.String(length=64), nullable=True),
        )
    if "health_retry_count" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("health_retry_count", sa.Integer(), nullable=False, server_default="0"),
        )
    if "health_locked_by" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("health_locked_by", sa.String(length=128), nullable=True),
        )
    if "health_locked_until" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("health_locked_until", sa.DateTime(timezone=True), nullable=True),
        )

    if "ix_connected_accounts_next_health_check_at" not in ca_idx:
        op.create_index(
            "ix_connected_accounts_next_health_check_at",
            "connected_accounts",
            ["next_health_check_at"],
        )
    if "ix_connected_accounts_health_locked_until" not in ca_idx:
        op.create_index(
            "ix_connected_accounts_health_locked_until",
            "connected_accounts",
            ["health_locked_until"],
        )
    if "ix_connected_accounts_health_due" not in ca_idx:
        op.create_index(
            "ix_connected_accounts_health_due",
            "connected_accounts",
            ["status", "health_status", "next_health_check_at"],
        )

    ot_cols = {c["name"] for c in inspector.get_columns("oauth_tokens")}
    if "last_refreshed_at" not in ot_cols:
        op.add_column(
            "oauth_tokens",
            sa.Column("last_refreshed_at", sa.DateTime(timezone=True), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    ot_cols = {c["name"] for c in inspector.get_columns("oauth_tokens")}
    if "last_refreshed_at" in ot_cols:
        op.drop_column("oauth_tokens", "last_refreshed_at")

    ca_cols = {c["name"] for c in inspector.get_columns("connected_accounts")}
    ca_idx = {i["name"] for i in inspector.get_indexes("connected_accounts")}
    ca_checks = {c["name"] for c in inspector.get_check_constraints("connected_accounts")}

    for idx_name in (
        "ix_connected_accounts_health_due",
        "ix_connected_accounts_health_locked_until",
        "ix_connected_accounts_next_health_check_at",
    ):
        if idx_name in ca_idx:
            op.drop_index(idx_name, table_name="connected_accounts")

    with op.batch_alter_table("connected_accounts") as batch_op:
        if "ck_connected_accounts_valid_health_status" in ca_checks:
            batch_op.drop_constraint("ck_connected_accounts_valid_health_status", type_="check")
        for col_name in (
            "health_locked_until",
            "health_locked_by",
            "health_retry_count",
            "last_error_code",
            "last_refresh_status",
            "next_health_check_at",
            "last_successful_health_check_at",
            "last_health_check_at",
            "health_status",
        ):
            if col_name in ca_cols:
                batch_op.drop_column(col_name)
