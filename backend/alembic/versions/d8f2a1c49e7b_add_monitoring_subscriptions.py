"""add monitoring_subscriptions table

Revision ID: d8f2a1c49e7b
Revises: c1e7f4a92b0d
Create Date: 2026-11-29 20:55:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "d8f2a1c49e7b"
down_revision: Union[str, None] = "c1e7f4a92b0d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "monitoring_subscriptions" not in existing_tables:
        op.create_table(
            "monitoring_subscriptions",
            sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.String(length=36),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("email_hash", sa.String(length=64), nullable=False),
            sa.Column("encrypted_email", sa.Text(), nullable=False),
            sa.Column("encryption_key_id", sa.String(length=64), nullable=True),
            sa.Column("source", sa.String(length=32), nullable=False, server_default="manual"),
            sa.Column("consent_given", sa.Boolean(), nullable=False),
            sa.Column("consent_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
            sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_successful_check_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("next_check_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_breach_count", sa.Integer(), nullable=True),
            sa.Column("last_breach_fingerprints", sa.JSON(), nullable=False),
            sa.Column("last_error_code", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "status IN ('pending', 'active', 'paused', 'error', 'needs_attention')",
                name="ck_monitoring_subscriptions_valid_status",
            ),
            sa.CheckConstraint(
                "source IN ('manual')",
                name="ck_monitoring_subscriptions_valid_source",
            ),
            sa.CheckConstraint(
                "length(email_hash) = 64",
                name="ck_monitoring_subscriptions_email_hash_len",
            ),
            sa.CheckConstraint(
                "consent_given AND consent_at IS NOT NULL",
                name="ck_monitoring_subscriptions_valid_consent",
            ),
        )
        op.create_index("ix_monitoring_subscriptions_user_id", "monitoring_subscriptions", ["user_id"])
        op.create_index("ix_monitoring_subscriptions_email_hash", "monitoring_subscriptions", ["email_hash"])
        op.create_index("ix_monitoring_subscriptions_next_check_at", "monitoring_subscriptions", ["next_check_at"])
        op.create_index(
            "ix_monitoring_subscriptions_user_email",
            "monitoring_subscriptions",
            ["user_id", "email_hash"],
        )
        op.create_index(
            "ix_monitoring_subscriptions_enabled_next_check",
            "monitoring_subscriptions",
            ["is_enabled", "status", "next_check_at"],
        )
        op.create_index(
            "uq_monitoring_subscriptions_active_user_email",
            "monitoring_subscriptions",
            ["user_id", "email_hash"],
            unique=True,
            sqlite_where=sa.text("is_enabled = 1 AND status != 'paused'"),
            postgresql_where=sa.text("is_enabled IS TRUE AND status != 'paused'"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "monitoring_subscriptions" in existing_tables:
        op.drop_index("uq_monitoring_subscriptions_active_user_email", table_name="monitoring_subscriptions")
        op.drop_index("ix_monitoring_subscriptions_enabled_next_check", table_name="monitoring_subscriptions")
        op.drop_index("ix_monitoring_subscriptions_user_email", table_name="monitoring_subscriptions")
        op.drop_index("ix_monitoring_subscriptions_next_check_at", table_name="monitoring_subscriptions")
        op.drop_index("ix_monitoring_subscriptions_email_hash", table_name="monitoring_subscriptions")
        op.drop_index("ix_monitoring_subscriptions_user_id", table_name="monitoring_subscriptions")
        op.drop_table("monitoring_subscriptions")
