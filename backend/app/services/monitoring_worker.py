"""
Scheduled HIBP Breach Monitoring Worker Service (Task 4.3).

Concurrency & privacy guarantees:
- Never holds a database transaction open during external HIBP HTTP requests.
- Claims due subscriptions in bounded batches using PostgreSQL
  `SELECT ... FOR UPDATE SKIP LOCKED` and short-lived lease timestamps
  (`processing_locked_until`) so crashed workers recover cleanly.
- Decrypts email addresses strictly in-memory for the HIBP request and discards
  plaintext immediately; never logs emails, API keys, or headers.
- First successful check establishes the baseline without populating
  `pending_new_fingerprints`; subsequent checks append newly discovered
  fingerprints deduplicated for Task 4.4 alert consumption.
- Provider failures never overwrite the previous successful breach baseline.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.crypto import TokenCipher, TokenCryptoError, get_token_cipher
from app.models.monitoring_subscription import (
    MonitoringStatus,
    MonitoringSubscription,
    compute_breach_fingerprints,
    decrypt_monitored_email,
)
from app.models.worker import ScheduledJob
from app.services.breach_provider import HibpBreachProvider, HibpMonitoringOutcome

logger = logging.getLogger(__name__)

ELIGIBLE_MONITORING_STATUSES = (
    MonitoringStatus.PENDING.value,
    MonitoringStatus.ACTIVE.value,
    MonitoringStatus.ERROR.value,
)


@dataclass(frozen=True)
class ClaimedSubscription:
    id: str
    encrypted_email: str


def claim_due_monitoring_subscriptions(
    db: Session,
    *,
    worker_id: str,
    batch_size: int,
    lock_seconds: int,
    now: datetime | None = None,
) -> list[ClaimedSubscription]:
    """
    Atomically claim a bounded batch of due, enabled monitoring subscriptions
    and release the DB transaction immediately before any external HTTP calls.
    """
    current = now or datetime.utcnow()
    query = (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.is_enabled.is_(True),
            MonitoringSubscription.status.in_(ELIGIBLE_MONITORING_STATUSES),
            MonitoringSubscription.next_check_at.is_not(None),
            MonitoringSubscription.next_check_at <= current,
            or_(
                MonitoringSubscription.processing_locked_until.is_(None),
                MonitoringSubscription.processing_locked_until < current,
            ),
        )
        .order_by(MonitoringSubscription.next_check_at.asc())
        .limit(max(1, batch_size))
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    rows = query.all()
    if not rows:
        db.rollback()
        return []

    lock_until = current + timedelta(seconds=max(1, lock_seconds))
    claimed: list[ClaimedSubscription] = []
    for sub in rows:
        sub.processing_locked_by = worker_id
        sub.processing_locked_until = lock_until
        claimed.append(ClaimedSubscription(id=sub.id, encrypted_email=sub.encrypted_email))

    db.commit()
    return claimed


def _release_unprocessed_claims(
    db: Session,
    *,
    remaining_ids: list[str],
    worker_id: str,
    defer_until: datetime | None = None,
) -> None:
    if not remaining_ids:
        return
    updates: dict = {
        "processing_locked_by": None,
        "processing_locked_until": None,
    }
    if defer_until is not None:
        updates["next_check_at"] = defer_until
    (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.id.in_(remaining_ids),
            MonitoringSubscription.processing_locked_by == worker_id,
        )
        .update(updates, synchronize_session=False)
    )
    db.commit()


def apply_monitoring_outcome(
    db: Session,
    *,
    subscription_id: str,
    worker_id: str,
    outcome: HibpMonitoringOutcome | None,
    decrypt_error_code: str | None = None,
    now: datetime | None = None,
) -> bool:
    """
    Persist the outcome of a single subscription check in its own short transaction.
    Respects concurrent user pause/disable actions and preserves prior baselines on failure.
    """
    settings = get_settings()
    current = now or datetime.utcnow()

    sub = db.get(MonitoringSubscription, subscription_id)
    if sub is None:
        db.rollback()
        return False

    sub.processing_locked_by = None
    sub.processing_locked_until = None

    if not sub.is_enabled or sub.status == MonitoringStatus.PAUSED.value:
        db.commit()
        return False

    sub.last_checked_at = current

    if decrypt_error_code is not None:
        sub.status = MonitoringStatus.NEEDS_ATTENTION.value
        sub.last_error_code = decrypt_error_code
        sub.next_check_at = None
        db.commit()
        return True

    assert outcome is not None

    if outcome.outcome == "success":
        current_fps = compute_breach_fingerprints(outcome.breaches)
        if sub.last_successful_check_at is None:
            # First successful check establishes baseline without pending alerts
            sub.pending_new_fingerprints = []
        else:
            existing_baseline = set(sub.last_breach_fingerprints or [])
            acknowledged = set(sub.acknowledged_breach_fingerprints or [])
            newly_discovered = set(current_fps) - existing_baseline - acknowledged
            if newly_discovered:
                existing_pending = set(sub.pending_new_fingerprints or [])
                sub.pending_new_fingerprints = sorted(existing_pending | newly_discovered)

        sub.last_breach_fingerprints = current_fps
        sub.last_breach_count = len(current_fps)
        sub.last_successful_check_at = current
        sub.status = MonitoringStatus.ACTIVE.value
        sub.last_error_code = None
        sub.retry_count = 0
        sub.next_check_at = current + timedelta(seconds=settings.HIBP_MONITORING_POLL_INTERVAL_SECONDS)
        db.commit()
        return True

    if outcome.outcome == "auth_error":
        sub.status = MonitoringStatus.NEEDS_ATTENTION.value
        sub.last_error_code = outcome.error_code or "hibp_auth_error"
        sub.next_check_at = None
        db.commit()
        return True

    if outcome.outcome == "rate_limited":
        retry_after = max(1, outcome.retry_after_seconds or 60)
        sub.retry_count = int(sub.retry_count or 0) + 1
        sub.status = MonitoringStatus.ERROR.value
        sub.last_error_code = outcome.error_code or "hibp_rate_limited"
        sub.next_check_at = current + timedelta(seconds=retry_after)
        db.commit()
        return True

    # temporary_error or unexpected_error
    sub.retry_count = int(sub.retry_count or 0) + 1
    sub.last_error_code = outcome.error_code or "hibp_upstream_error"
    if sub.retry_count >= settings.HIBP_MONITORING_MAX_RETRIES:
        sub.status = MonitoringStatus.NEEDS_ATTENTION.value
        sub.next_check_at = None
    else:
        delay = min(
            settings.HIBP_MONITORING_RETRY_BASE_SECONDS * (2 ** max(0, sub.retry_count - 1)),
            settings.HIBP_MONITORING_RETRY_MAX_SECONDS,
        )
        sub.status = MonitoringStatus.ERROR.value
        sub.next_check_at = current + timedelta(seconds=delay)
    db.commit()
    return True


def _apply_global_hibp_rate_limit_backoff(db: Session, *, retry_after_seconds: int, now: datetime) -> None:
    """Coordinate HIBP 429 Retry-After across all workers via ScheduledJob.next_run_at."""
    job = db.get(ScheduledJob, "hibp_breach_monitoring")
    if job is None:
        return
    backoff_until = now + timedelta(seconds=max(1, retry_after_seconds))
    if job.next_run_at is None or job.next_run_at < backoff_until:
        job.next_run_at = backoff_until
    db.commit()


def run_hibp_monitoring_batch(
    db: Session,
    *,
    worker_id: str = "worker",
    provider: HibpBreachProvider | None = None,
    cipher: TokenCipher | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """
    Execute one bounded batch of HIBP monitoring checks.
    Returns the number of subscriptions processed.
    """
    settings = get_settings()
    if provider is None:
        if not settings.HIBP_API_KEY or not settings.HIBP_API_KEY.strip():
            logger.info("hibp_monitoring_skipped reason=api_key_not_configured")
            return 0
        provider = HibpBreachProvider(settings.HIBP_API_KEY)

    active_cipher = cipher or get_token_cipher()

    claimed = claim_due_monitoring_subscriptions(
        db,
        worker_id=worker_id,
        batch_size=settings.HIBP_MONITORING_BATCH_SIZE,
        lock_seconds=settings.HIBP_MONITORING_LOCK_SECONDS,
    )
    if not claimed:
        return 0

    processed = 0
    errors = 0
    for idx, item in enumerate(claimed):
        if idx > 0 and settings.HIBP_RATE_LIMIT_DELAY_SECONDS > 0:
            sleep_fn(settings.HIBP_RATE_LIMIT_DELAY_SECONDS)

        outcome: HibpMonitoringOutcome | None = None
        decrypt_error: str | None = None
        plaintext_email: str | None = None
        try:
            plaintext_email = decrypt_monitored_email(item.encrypted_email, cipher=active_cipher)
            outcome = provider.check_email_for_monitoring(
                plaintext_email,
                timeout_seconds=settings.HIBP_REQUEST_TIMEOUT_SECONDS,
            )
        except (TokenCryptoError, ValueError):
            decrypt_error = "email_decryption_failed"
        finally:
            plaintext_email = None

        now = datetime.utcnow()
        applied = apply_monitoring_outcome(
            db,
            subscription_id=item.id,
            worker_id=worker_id,
            outcome=outcome,
            decrypt_error_code=decrypt_error,
            now=now,
        )
        if applied:
            processed += 1
            if decrypt_error is not None or (outcome is not None and outcome.outcome != "success"):
                errors += 1

        if outcome is not None and outcome.outcome == "rate_limited":
            retry_after = max(1, outcome.retry_after_seconds or 60)
            remaining_ids = [rem.id for rem in claimed[idx + 1 :]]
            _release_unprocessed_claims(
                db,
                remaining_ids=remaining_ids,
                worker_id=worker_id,
                defer_until=now + timedelta(seconds=retry_after),
            )
            _apply_global_hibp_rate_limit_backoff(db, retry_after_seconds=retry_after, now=now)
            break

    logger.info("hibp_monitoring_batch_finished processed=%d errors=%d", processed, errors)
    return processed
