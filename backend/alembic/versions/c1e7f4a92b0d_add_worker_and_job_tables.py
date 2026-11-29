"""add worker and job tables

Revision ID: c1e7f4a92b0d
Revises: a4c9e1b23d5f
Create Date: 2026-11-29 12:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c1e7f4a92b0d"
down_revision: Union[str, None] = "a4c9e1b23d5f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "scheduled_jobs" not in existing_tables:
        op.create_table(
            "scheduled_jobs",
            sa.Column("job_key", sa.String(length=64), primary_key=True, nullable=False),
            sa.Column("description", sa.String(length=255), nullable=False),
            sa.Column("interval_seconds", sa.Integer(), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="idle"),
            sa.Column("next_run_at", sa.DateTime(), nullable=True),
            sa.Column("last_run_at", sa.DateTime(), nullable=True),
            sa.Column("last_success_at", sa.DateTime(), nullable=True),
            sa.Column("locked_by", sa.String(length=128), nullable=True),
            sa.Column("locked_until", sa.DateTime(), nullable=True),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_scheduled_jobs_next_run_at", "scheduled_jobs", ["next_run_at"])
        op.create_index("ix_scheduled_jobs_status_next_run", "scheduled_jobs", ["status", "next_run_at"])
        op.create_index("ix_scheduled_jobs_locked_until", "scheduled_jobs", ["locked_until"])

    if "job_executions" not in existing_tables:
        op.create_table(
            "job_executions",
            sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
            sa.Column(
                "job_key",
                sa.String(length=64),
                sa.ForeignKey("scheduled_jobs.job_key", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("worker_id", sa.String(length=128), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("attempt", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("records_processed", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("finished_at", sa.DateTime(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
        )
        op.create_index("ix_job_executions_job_key", "job_executions", ["job_key"])
        op.create_index("ix_job_executions_started_at", "job_executions", ["started_at"])
        op.create_index("ix_job_executions_job_started", "job_executions", ["job_key", "started_at"])
        op.create_index("ix_job_executions_status_started", "job_executions", ["status", "started_at"])

    if "worker_heartbeats" not in existing_tables:
        op.create_table(
            "worker_heartbeats",
            sa.Column("worker_id", sa.String(length=128), primary_key=True, nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="running"),
            sa.Column("current_job_key", sa.String(length=64), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("last_heartbeat_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_worker_heartbeats_last_heartbeat_at", "worker_heartbeats", ["last_heartbeat_at"])
        op.create_index(
            "ix_worker_heartbeats_status_last_seen",
            "worker_heartbeats",
            ["status", "last_heartbeat_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "worker_heartbeats" in existing_tables:
        op.drop_index("ix_worker_heartbeats_status_last_seen", table_name="worker_heartbeats")
        op.drop_index("ix_worker_heartbeats_last_heartbeat_at", table_name="worker_heartbeats")
        op.drop_table("worker_heartbeats")

    if "job_executions" in existing_tables:
        op.drop_index("ix_job_executions_status_started", table_name="job_executions")
        op.drop_index("ix_job_executions_job_started", table_name="job_executions")
        op.drop_index("ix_job_executions_started_at", table_name="job_executions")
        op.drop_index("ix_job_executions_job_key", table_name="job_executions")
        op.drop_table("job_executions")

    if "scheduled_jobs" in existing_tables:
        op.drop_index("ix_scheduled_jobs_locked_until", table_name="scheduled_jobs")
        op.drop_index("ix_scheduled_jobs_status_next_run", table_name="scheduled_jobs")
        op.drop_index("ix_scheduled_jobs_next_run_at", table_name="scheduled_jobs")
        op.drop_table("scheduled_jobs")
