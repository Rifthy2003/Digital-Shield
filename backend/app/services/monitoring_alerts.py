"""
Pending Breach Fingerprint -> Centralized Alert Processor (Task 4.4).

Transactional & concurrency guarantees:
- Claims subscriptions with unacknowledged `pending_new_fingerprints` using
  PostgreSQL `FOR UPDATE SKIP LOCKED` so concurrent workers never duplicate alerts.
- Preserves `pending_new_fingerprints` if alert creation fails; only acknowledges
  and clears `pending_new_fingerprints` in the same DB transaction after
  `create_or_update_alert()` succeeds.
- Never exposes plaintext email addresses, email hashes, raw HIBP descriptions,
  or internal fingerprints in alert messages or details.
"""
from __future__ import annotations

import logging

from sqlalchemy import String, cast
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.crypto import TokenCipher, TokenCryptoError, get_token_cipher
from app.models.alert import AlertCategory, AlertSeverity
from app.models.monitoring_subscription import (
    MonitoringSubscription,
    decrypt_monitored_email,
    mask_email,
)
from app.services.alert_service import create_or_update_alert
from app.services.security_score import record_security_score_if_changed

logger = logging.getLogger(__name__)


def _safe_masked_display(encrypted_email: str, cipher: TokenCipher | None) -> str:
    try:
        active_cipher = cipher or get_token_cipher()
        return mask_email(decrypt_monitored_email(encrypted_email, cipher=active_cipher))
    except (TokenCryptoError, ValueError):
        return "your monitored email"


def process_pending_breach_alerts(
    db: Session,
    *,
    batch_size: int | None = None,
    cipher: TokenCipher | None = None,
) -> int:
    """
    Convert pending breach fingerprints into deduplicated centralized alerts
    and update Security Score snapshots when exposure changes.
    Returns the number of subscriptions whose pending fingerprints were processed.
    """
    settings = get_settings()
    limit = batch_size if batch_size is not None else settings.HIBP_ALERT_PROCESSING_BATCH_SIZE

    query = (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.pending_new_fingerprints.is_not(None),
            cast(MonitoringSubscription.pending_new_fingerprints, String) != "[]",
        )
        .order_by(MonitoringSubscription.updated_at.asc())
        .limit(max(1, limit))
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    subscriptions = query.all()
    if not subscriptions:
        db.rollback()
        return 0

    sub_ids = [sub.id for sub in subscriptions]
    # Release initial batch lock and process each subscription in its own atomic transaction
    db.rollback()

    processed_count = 0
    for sub_id in sub_ids:
        try:
            row_query = db.query(MonitoringSubscription).filter(MonitoringSubscription.id == sub_id)
            if db.bind is not None and db.bind.dialect.name == "postgresql":
                row_query = row_query.with_for_update(skip_locked=True)
            sub = row_query.first()
            if sub is None:
                db.rollback()
                continue

            pending = list(sub.pending_new_fingerprints or [])
            if not pending:
                db.rollback()
                continue

            acked = set(sub.acknowledged_breach_fingerprints or [])
            unacked = [fp for fp in pending if fp not in acked]

            if unacked:
                masked = _safe_masked_display(sub.encrypted_email, cipher)
                count = len(unacked)
                if count == 1:
                    message = (
                        f"A newly discovered data breach affects {masked}. "
                        "Change passwords on affected accounts and enable MFA."
                    )
                else:
                    message = (
                        f"{count} newly discovered data breaches affect {masked}. "
                        "Change passwords on affected accounts and enable MFA."
                    )

                create_or_update_alert(
                    db,
                    user_id=sub.user_id,
                    severity=AlertSeverity.HIGH,
                    category=AlertCategory.BREACH_EXPOSURE,
                    title="New data breach detected",
                    message=message,
                    dedupe_key=f"monitoring_breach:{sub.email_hash}",
                    action_url="/breach-checker",
                    details={
                        "subscription_id": sub.id,
                        "new_breach_count": count,
                        "total_breach_count": sub.last_breach_count or count,
                        "source": "continuous_monitoring",
                    },
                )
                if sub.user is not None:
                    record_security_score_if_changed(db, sub.user, trigger="breach_monitoring")

            sub.acknowledged_breach_fingerprints = sorted(acked | set(pending))
            sub.pending_new_fingerprints = []
            db.commit()
            processed_count += 1
        except Exception:
            db.rollback()
            logger.exception("monitoring_alert_processing_failed subscription_id=%s", sub_id)
            raise

    if processed_count:
        logger.info("monitoring_alert_processing_completed subscriptions=%d", processed_count)
    return processed_count
