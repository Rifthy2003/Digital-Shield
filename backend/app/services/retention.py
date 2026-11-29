"""
Data retention & bounded batch cleanup services.

Safety guarantees:
- Never deletes active ConnectedAccount or OAuthToken records.
- Never deletes unresolved Alert records, AuditLog entries, BreachCheck history,
  or IncidentReport records.
- Uses bounded batch deletions to avoid long-running database transactions.
- Logs only aggregate counts; never logs PII, emails, URLs, or secrets.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.message_check import MessageCheck
from app.models.oauth import OAuthState
from app.models.url_check import UrlCheck
from app.models.worker import JobExecution

logger = logging.getLogger(__name__)

DEFAULT_CLEANUP_BATCH_SIZE = 500
DEFAULT_MAX_BATCHES_PER_RUN = 20


def cleanup_expired_oauth_states(
    db: Session,
    batch_size: int = DEFAULT_CLEANUP_BATCH_SIZE,
    *,
    grace_seconds: int = 0,
    used_retention_hours: int | None = None,
) -> int:
    """
    Bounded cleanup of expired (and optionally long-consumed) `OAuthState` rows.
    Never touches active unconsumed states, `ConnectedAccount`, or `OAuthToken`.
    """
    now = datetime.utcnow()
    expiry_cutoff = now - timedelta(seconds=max(0, grace_seconds))
    condition = OAuthState.expires_at < expiry_cutoff

    if used_retention_hours is not None:
        used_cutoff = now - timedelta(hours=max(1, used_retention_hours))
        condition = or_(
            condition,
            (OAuthState.used.is_(True) & (OAuthState.created_at < used_cutoff)),
        )

    expired_ids = [
        row[0]
        for row in db.query(OAuthState.id)
        .filter(condition)
        .limit(batch_size)
        .all()
    ]
    if not expired_ids:
        return 0

    deleted = (
        db.query(OAuthState)
        .filter(OAuthState.id.in_(expired_ids))
        .delete(synchronize_session=False)
    )
    db.commit()
    count = int(deleted or 0)
    if count:
        logger.info("retention_cleanup job=oauth_state_cleanup deleted=%d", count)
    return count


def _delete_in_batches(
    db: Session,
    model,
    filter_expr,
    *,
    job_name: str,
    batch_size: int,
    max_batches: int,
) -> int:
    total_deleted = 0
    for _ in range(max_batches):
        ids = [
            row[0]
            for row in db.query(model.id)
            .filter(filter_expr)
            .limit(batch_size)
            .all()
        ]
        if not ids:
            break
        deleted = (
            db.query(model)
            .filter(model.id.in_(ids))
            .delete(synchronize_session=False)
        )
        db.commit()
        batch_count = int(deleted or 0)
        total_deleted += batch_count
        if batch_count < batch_size:
            break

    if total_deleted:
        logger.info("retention_cleanup job=%s deleted=%d", job_name, total_deleted)
    return total_deleted


def cleanup_url_checks(
    db: Session,
    *,
    retention_days: int | None = None,
    batch_size: int | None = None,
    max_batches: int = DEFAULT_MAX_BATCHES_PER_RUN,
) -> int:
    """Delete expired `UrlCheck` records older than `URL_CHECK_RETENTION_DAYS`."""
    settings = get_settings()
    days = retention_days if retention_days is not None else settings.URL_CHECK_RETENTION_DAYS
    limit = batch_size if batch_size is not None else settings.WORKER_CLEANUP_BATCH_SIZE
    cutoff = datetime.utcnow() - timedelta(days=max(1, days))
    return _delete_in_batches(
        db,
        UrlCheck,
        UrlCheck.checked_at < cutoff,
        job_name="url_check_retention",
        batch_size=limit,
        max_batches=max_batches,
    )


def cleanup_message_checks(
    db: Session,
    *,
    retention_days: int | None = None,
    batch_size: int | None = None,
    max_batches: int = DEFAULT_MAX_BATCHES_PER_RUN,
) -> int:
    """Delete expired `MessageCheck` records older than `MESSAGE_CHECK_RETENTION_DAYS`."""
    settings = get_settings()
    days = retention_days if retention_days is not None else settings.MESSAGE_CHECK_RETENTION_DAYS
    limit = batch_size if batch_size is not None else settings.WORKER_CLEANUP_BATCH_SIZE
    cutoff = datetime.utcnow() - timedelta(days=max(1, days))
    return _delete_in_batches(
        db,
        MessageCheck,
        MessageCheck.checked_at < cutoff,
        job_name="message_check_retention",
        batch_size=limit,
        max_batches=max_batches,
    )


def cleanup_job_execution_history(
    db: Session,
    *,
    retention_days: int | None = None,
    failure_retention_days: int | None = None,
    batch_size: int | None = None,
    max_batches: int = DEFAULT_MAX_BATCHES_PER_RUN,
) -> int:
    """
    Delete old `JobExecution` history in bounded batches while preserving:
    - Any currently `running` execution records.
    - Recent `failed` execution records within `JOB_FAILURE_RETENTION_DAYS`.
    """
    settings = get_settings()
    days = retention_days if retention_days is not None else settings.JOB_HISTORY_RETENTION_DAYS
    fail_days = (
        failure_retention_days
        if failure_retention_days is not None
        else settings.JOB_FAILURE_RETENTION_DAYS
    )
    limit = batch_size if batch_size is not None else settings.WORKER_CLEANUP_BATCH_SIZE
    now = datetime.utcnow()
    general_cutoff = now - timedelta(days=max(1, days))
    failure_cutoff = now - timedelta(days=max(days, fail_days))

    eligible_filter = or_(
        (JobExecution.status.in_(["succeeded", "aborted"]) & (JobExecution.started_at < general_cutoff)),
        ((JobExecution.status == "failed") & (JobExecution.started_at < failure_cutoff)),
    )
    return _delete_in_batches(
        db,
        JobExecution,
        eligible_filter,
        job_name="job_history_retention",
        batch_size=limit,
        max_batches=max_batches,
    )
