"""
PostgreSQL-backed scheduled job registry, locking, retry/backoff, and health service.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import Callable

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.worker import JobExecution, ScheduledJob, WorkerHeartbeat
from app.services.account_health import run_account_health_checks
from app.services.monitoring_alerts import process_pending_breach_alerts
from app.services.monitoring_worker import run_hibp_monitoring_batch
from app.services.retention import (
    cleanup_expired_oauth_states,
    cleanup_job_execution_history,
    cleanup_message_checks,
    cleanup_url_checks,
)

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(r"(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_KEY_VALUE_SECRET_RE = re.compile(
    r"\b(password|passwd|secret|client_secret|token|access_token|refresh_token|api_key|authorization)\s*[:=]\s*[^\s,;'\"]+",
    re.IGNORECASE,
)


def sanitize_error_message(error: Exception | str | None, max_length: int = 500) -> str | None:
    """Sanitize error messages so secrets, tokens, emails, and URLs are never persisted."""
    if error is None:
        return None
    text = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error)
    text = _AUTH_HEADER_RE.sub(r"\1 [redacted]", text)
    text = _KEY_VALUE_SECRET_RE.sub(r"\1=[redacted]", text)
    text = _EMAIL_RE.sub("[redacted-email]", text)
    text = _URL_RE.sub("[redacted-url]", text)
    text = " ".join(text.split())
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text or "Unknown error"


def _run_oauth_state_cleanup(db: Session) -> int:
    settings = get_settings()
    return cleanup_expired_oauth_states(
        db,
        batch_size=settings.WORKER_CLEANUP_BATCH_SIZE,
        grace_seconds=settings.OAUTH_STATE_CLEANUP_GRACE_SECONDS,
        used_retention_hours=settings.OAUTH_STATE_USED_RETENTION_HOURS,
    )


def _run_url_check_retention(db: Session) -> int:
    return cleanup_url_checks(db)


def _run_message_check_retention(db: Session) -> int:
    return cleanup_message_checks(db)


def _run_job_history_retention(db: Session) -> int:
    return cleanup_job_execution_history(db)


def _run_hibp_breach_monitoring(db: Session) -> int:
    return run_hibp_monitoring_batch(db)


def _run_hibp_breach_alert_processing(db: Session) -> int:
    return process_pending_breach_alerts(db)


def _run_connected_account_health(db: Session) -> int:
    return run_account_health_checks(db)


JOB_HANDLERS: dict[str, Callable[[Session], int]] = {
    "oauth_state_cleanup": _run_oauth_state_cleanup,
    "url_check_retention": _run_url_check_retention,
    "message_check_retention": _run_message_check_retention,
    "job_history_retention": _run_job_history_retention,
    "hibp_breach_monitoring": _run_hibp_breach_monitoring,
    "hibp_breach_alert_processing": _run_hibp_breach_alert_processing,
    "connected_account_health": _run_connected_account_health,
}


def get_job_definitions() -> list[dict]:
    settings = get_settings()
    return [
        {
            "job_key": "oauth_state_cleanup",
            "description": "Clean up expired and long-consumed OAuthState rows in bounded batches.",
            "interval_seconds": settings.WORKER_OAUTH_CLEANUP_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "url_check_retention",
            "description": "Delete UrlCheck rows older than URL_CHECK_RETENTION_DAYS.",
            "interval_seconds": settings.WORKER_URL_RETENTION_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "message_check_retention",
            "description": "Delete MessageCheck rows older than MESSAGE_CHECK_RETENTION_DAYS.",
            "interval_seconds": settings.WORKER_MESSAGE_RETENTION_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "job_history_retention",
            "description": "Prune old JobExecution history while preserving running and recent failed records.",
            "interval_seconds": settings.WORKER_HISTORY_CLEANUP_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "hibp_breach_monitoring",
            "description": "Check due email monitoring subscriptions against the HIBP Breach API.",
            "interval_seconds": settings.HIBP_MONITORING_JOB_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "hibp_breach_alert_processing",
            "description": "Convert pending breach fingerprints into deduplicated centralized alerts.",
            "interval_seconds": settings.HIBP_ALERT_PROCESSING_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
        {
            "job_key": "connected_account_health",
            "description": "Verify connected OAuth account token health and refresh expiring tokens.",
            "interval_seconds": settings.ACCOUNT_HEALTH_JOB_INTERVAL_SECONDS,
            "max_attempts": settings.WORKER_JOB_MAX_ATTEMPTS,
        },
    ]


def ensure_scheduled_jobs(db: Session, *, now: datetime | None = None) -> None:
    """Register initial scheduled jobs idempotently and sync config intervals."""
    current = now or datetime.utcnow()
    for definition in get_job_definitions():
        existing = db.get(ScheduledJob, definition["job_key"])
        if existing is None:
            db.add(
                ScheduledJob(
                    job_key=definition["job_key"],
                    description=definition["description"],
                    interval_seconds=definition["interval_seconds"],
                    max_attempts=definition["max_attempts"],
                    status="idle",
                    next_run_at=current,
                )
            )
        else:
            existing.description = definition["description"]
            existing.interval_seconds = definition["interval_seconds"]
            existing.max_attempts = definition["max_attempts"]
    db.commit()


def claim_next_due_job(
    db: Session,
    *,
    worker_id: str,
    lease_seconds: int,
    now: datetime | None = None,
) -> tuple[str, str] | None:
    """
    Atomically claim the next due job using PostgreSQL `FOR UPDATE SKIP LOCKED`
    (when supported by the dialect). Also recovers jobs whose worker lease expired.
    Returns `(job_key, execution_id)` or `None`.
    """
    current = now or datetime.utcnow()
    query = (
        db.query(ScheduledJob)
        .filter(
            ScheduledJob.next_run_at.is_not(None),
            ScheduledJob.next_run_at <= current,
            or_(
                ScheduledJob.status == "idle",
                (
                    (ScheduledJob.status == "running")
                    & ScheduledJob.locked_until.is_not(None)
                    & (ScheduledJob.locked_until < current)
                ),
            ),
        )
        .order_by(ScheduledJob.next_run_at.asc())
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    job = query.first()
    if job is None:
        db.rollback()
        return None

    # Mark any orphaned running executions for a recovered stale lease as failed
    if job.status == "running":
        (
            db.query(JobExecution)
            .filter(
                JobExecution.job_key == job.job_key,
                JobExecution.status == "running",
            )
            .update(
                {
                    "status": "failed",
                    "finished_at": current,
                    "error_message": "Stale worker lease expired; recovered by next worker.",
                },
                synchronize_session=False,
            )
        )

    job.status = "running"
    job.locked_by = worker_id
    job.locked_until = current + timedelta(seconds=max(1, lease_seconds))
    job.last_run_at = current
    job.attempt_count = int(job.attempt_count or 0) + 1

    execution = JobExecution(
        job_key=job.job_key,
        worker_id=worker_id,
        status="running",
        attempt=job.attempt_count,
        records_processed=0,
        started_at=current,
    )
    db.add(execution)
    db.commit()
    return job.job_key, execution.id


def complete_job_success(
    db: Session,
    *,
    job_key: str,
    execution_id: str,
    records_processed: int,
    now: datetime | None = None,
) -> None:
    current = now or datetime.utcnow()
    job = db.get(ScheduledJob, job_key)
    if job is not None:
        job.status = "idle"
        job.locked_by = None
        job.locked_until = None
        job.attempt_count = 0
        job.last_error = None
        job.last_success_at = current
        default_next = current + timedelta(seconds=job.interval_seconds)
        if job.next_run_at is None or job.next_run_at < default_next:
            job.next_run_at = default_next

    execution = db.get(JobExecution, execution_id)
    if execution is not None:
        execution.status = "succeeded"
        execution.records_processed = int(records_processed)
        execution.finished_at = current

    db.commit()


def complete_job_failure(
    db: Session,
    *,
    job_key: str,
    execution_id: str,
    error: Exception | str,
    now: datetime | None = None,
) -> None:
    settings = get_settings()
    current = now or datetime.utcnow()
    safe_error = sanitize_error_message(error)

    job = db.get(ScheduledJob, job_key)
    if job is not None:
        job.locked_by = None
        job.locked_until = None
        job.last_error = safe_error
        if job.attempt_count < job.max_attempts:
            delay = min(
                settings.WORKER_RETRY_BASE_SECONDS * (2 ** max(0, job.attempt_count - 1)),
                settings.WORKER_RETRY_MAX_SECONDS,
            )
            job.status = "idle"
            job.next_run_at = current + timedelta(seconds=delay)
        else:
            job.status = "failed"
            job.next_run_at = None

    execution = db.get(JobExecution, execution_id)
    if execution is not None:
        execution.status = "failed"
        execution.finished_at = current
        execution.error_message = safe_error

    db.commit()


def abort_job_on_shutdown(
    db: Session,
    *,
    job_key: str,
    execution_id: str,
    now: datetime | None = None,
) -> None:
    """
    Ensure an unfinished job interrupted by graceful shutdown is never marked
    as succeeded and its lock is cleanly released for the next worker.
    """
    db.rollback()
    current = now or datetime.utcnow()
    job = db.get(ScheduledJob, job_key)
    if job is not None:
        job.status = "idle"
        job.locked_by = None
        job.locked_until = None
        if job.attempt_count > 0:
            job.attempt_count -= 1
        job.next_run_at = current

    execution = db.get(JobExecution, execution_id)
    if execution is not None and execution.status == "running":
        execution.status = "aborted"
        execution.finished_at = current
        execution.error_message = "Worker shutdown before job completion."

    db.commit()


def upsert_worker_heartbeat(
    db: Session,
    *,
    worker_id: str,
    status: str = "running",
    current_job_key: str | None = None,
    now: datetime | None = None,
) -> None:
    current = now or datetime.utcnow()
    hb = db.get(WorkerHeartbeat, worker_id)
    if hb is None:
        hb = WorkerHeartbeat(
            worker_id=worker_id,
            status=status,
            current_job_key=current_job_key,
            started_at=current,
            last_heartbeat_at=current,
        )
        db.add(hb)
    else:
        hb.status = status
        hb.current_job_key = current_job_key
        hb.last_heartbeat_at = current
    db.commit()


def is_worker_healthy(db: Session, *, now: datetime | None = None) -> bool:
    """Return True iff at least one worker has a non-stale running heartbeat."""
    settings = get_settings()
    current = now or datetime.utcnow()
    cutoff = current - timedelta(seconds=settings.WORKER_HEARTBEAT_STALE_SECONDS)
    active_count = (
        db.query(WorkerHeartbeat.worker_id)
        .filter(
            WorkerHeartbeat.status == "running",
            WorkerHeartbeat.last_heartbeat_at >= cutoff,
        )
        .count()
    )
    return active_count > 0


def get_worker_health_summary(db: Session, *, now: datetime | None = None) -> dict:
    """Build an admin-only operational health summary without exposing PII or secrets."""
    settings = get_settings()
    current = now or datetime.utcnow()
    cutoff = current - timedelta(seconds=settings.WORKER_HEARTBEAT_STALE_SECONDS)

    heartbeats = db.query(WorkerHeartbeat).order_by(WorkerHeartbeat.last_heartbeat_at.desc()).all()
    active_workers = []
    stale_workers = []
    for hb in heartbeats:
        entry = {
            "worker_id": hb.worker_id,
            "status": hb.status,
            "current_job_key": hb.current_job_key,
            "started_at": hb.started_at.isoformat(),
            "last_heartbeat_at": hb.last_heartbeat_at.isoformat(),
        }
        if hb.status == "running" and hb.last_heartbeat_at >= cutoff:
            active_workers.append(entry)
        else:
            stale_workers.append(entry)

    jobs = [
        {
            "job_key": j.job_key,
            "description": j.description,
            "status": j.status,
            "interval_seconds": j.interval_seconds,
            "attempt_count": j.attempt_count,
            "max_attempts": j.max_attempts,
            "last_run_at": j.last_run_at.isoformat() if j.last_run_at else None,
            "last_success_at": j.last_success_at.isoformat() if j.last_success_at else None,
            "next_run_at": j.next_run_at.isoformat() if j.next_run_at else None,
            "last_error": j.last_error,
        }
        for j in db.query(ScheduledJob).order_by(ScheduledJob.job_key.asc()).all()
    ]

    recent_failures = [
        {
            "id": ex.id,
            "job_key": ex.job_key,
            "worker_id": ex.worker_id,
            "attempt": ex.attempt,
            "started_at": ex.started_at.isoformat(),
            "finished_at": ex.finished_at.isoformat() if ex.finished_at else None,
            "error_message": ex.error_message,
        }
        for ex in db.query(JobExecution)
        .filter(JobExecution.status == "failed")
        .order_by(JobExecution.started_at.desc())
        .limit(10)
        .all()
    ]

    return {
        "worker_running": len(active_workers) > 0,
        "heartbeat_stale_after_seconds": settings.WORKER_HEARTBEAT_STALE_SECONDS,
        "active_workers": active_workers,
        "stale_workers": stale_workers[:10],
        "jobs": jobs,
        "recent_failures": recent_failures,
    }
