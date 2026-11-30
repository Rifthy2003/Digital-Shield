"""add connected account platform

Revision ID: b7e3c9d12a4f
Revises: a2c8e5f14b9d
Create Date: 2026-11-30 21:10:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b7e3c9d12a4f"
down_revision: Union[str, None] = "a2c8e5f14b9d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    ca_cols = {c["name"] for c in inspector.get_columns("connected_accounts")}
    ca_checks = {c["name"] for c in inspector.get_check_constraints("connected_accounts")}

    if "platform" not in ca_cols:
        op.add_column(
            "connected_accounts",
            sa.Column("platform", sa.String(length=16), nullable=False, server_default="web"),
        )
    if "ck_connected_accounts_valid_platform" not in ca_checks:
        with op.batch_alter_table("connected_accounts") as batch_op:
            batch_op.create_check_constraint(
                "ck_connected_accounts_valid_platform",
                "platform IN ('web', 'android', 'ios')",
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    ca_cols = {c["name"] for c in inspector.get_columns("connected_accounts")}
    ca_checks = {c["name"] for c in inspector.get_check_constraints("connected_accounts")}

    with op.batch_alter_table("connected_accounts") as batch_op:
        if "ck_connected_accounts_valid_platform" in ca_checks:
            batch_op.drop_constraint("ck_connected_accounts_valid_platform", type_="check")
        if "platform" in ca_cols:
            batch_op.drop_column("platform")
