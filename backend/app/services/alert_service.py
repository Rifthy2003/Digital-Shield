"""
Centralized Alert & Deduplication Service.

Responsibilities:
- Create or update unresolved alerts using `dedupe_key` with concurrency-safe
  database enforcement (`uq_alerts_active_dedupe` partial unique index).
- Update `last_seen_at` (and message/details/severity escalation) on duplicate
  unresolved findings instead of flooding users with duplicate alerts.
- Permit creating a fresh alert once the prior alert with the same `dedupe_key`
  has been resolved (`is_resolved=True`).
- Validate `action_url` strictly against safe internal relative app routes.
- Sanitize `details` to ensure tokens, passwords, raw messages, or PII are never stored.
"""
from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import urlparse

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.alert import Alert, AlertCategory, AlertSeverity

ALLOWED_ACTION_ROUTES = frozenset({
    "/dashboard",
    "/alerts",
    "/breach-checker",
    "/password-health",
    "/connected-accounts",
    "/url-checker",
    "/message-checker",
    "/profile",
    "/incidents",
    "/emergency",
})

_FORBIDDEN_DETAIL_KEYS = frozenset({
    "password",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "secret",
    "client_secret",
    "raw_message",
    "raw_text",
    "content",
    "email",
    "authorization",
    "code",
})

_EMAIL_VALUE_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_SEVERITY_RANK = {
    AlertSeverity.INFO: 0,
    AlertSeverity.MEDIUM: 1,
    AlertSeverity.HIGH: 2,
}


def validate_action_url(action_url: str | None) -> str | None:
    """Validate that `action_url` is a safe internal relative route."""
    if action_url is None:
        return None
    cleaned = action_url.strip()
    if not cleaned:
        return None
    if not cleaned.startswith("/") or cleaned.startswith("//") or "\\" in cleaned:
        raise ValueError("action_url must be a safe internal relative path.")
    parsed = urlparse(cleaned)
    if parsed.scheme or parsed.netloc:
        raise ValueError("action_url must not contain a scheme or host.")
    if parsed.path not in ALLOWED_ACTION_ROUTES:
        raise ValueError(f"Unsupported action_url route: {parsed.path}")
    return cleaned


def sanitize_alert_details(details: dict | None) -> dict:
    """Strip sensitive or PII-bearing keys and email-like values from alert metadata."""
    if not details:
        return {}
    sanitized: dict = {}
    for key, value in details.items():
        if not isinstance(key, str):
            continue
        lowered = key.strip().lower()
        if lowered in _FORBIDDEN_DETAIL_KEYS or any(
            sensitive in lowered for sensitive in ("password", "secret", "token", "email")
        ):
            continue
        if isinstance(value, dict):
            sanitized[key] = sanitize_alert_details(value)
        elif isinstance(value, str):
            sanitized[key] = _EMAIL_VALUE_RE.sub("[redacted]", value)
        else:
            sanitized[key] = value
    return sanitized


def create_or_update_alert(
    db: Session,
    *,
    user_id: str,
    severity: AlertSeverity,
    category: AlertCategory,
    title: str,
    message: str,
    dedupe_key: str | None = None,
    action_url: str | None = None,
    details: dict | None = None,
) -> tuple[Alert, bool]:
    """
    Create a new alert or update an existing unresolved alert matching `(user_id, dedupe_key)`.

    Returns `(alert, created)` where `created` is True if a new row was inserted.
    """
    safe_action_url = validate_action_url(action_url)
    safe_details = sanitize_alert_details(details)
    normalized_key = dedupe_key.strip()[:128] if dedupe_key and dedupe_key.strip() else None
    now = datetime.utcnow()

    if normalized_key is not None:
        existing = (
            db.query(Alert)
            .filter(
                Alert.user_id == user_id,
                Alert.dedupe_key == normalized_key,
                Alert.is_resolved.is_(False),
            )
            .first()
        )
        if existing is not None:
            _apply_alert_update(existing, severity=severity, message=message, action_url=safe_action_url, details=safe_details, now=now)
            return existing, False

    alert = Alert(
        user_id=user_id,
        severity=severity,
        category=category,
        title=title,
        message=message,
        dedupe_key=normalized_key,
        action_url=safe_action_url,
        details=safe_details,
        is_read=False,
        is_resolved=False,
        created_at=now,
        last_seen_at=now,
    )

    if normalized_key is None:
        db.add(alert)
        db.flush()
        return alert, True

    # Savepoint-protected insert handles concurrent races against `uq_alerts_active_dedupe`.
    try:
        with db.begin_nested():
            db.add(alert)
            db.flush()
        return alert, True
    except IntegrityError:
        existing = (
            db.query(Alert)
            .filter(
                Alert.user_id == user_id,
                Alert.dedupe_key == normalized_key,
                Alert.is_resolved.is_(False),
            )
            .first()
        )
        if existing is None:
            raise
        _apply_alert_update(existing, severity=severity, message=message, action_url=safe_action_url, details=safe_details, now=now)
        return existing, False


def _apply_alert_update(
    existing: Alert,
    *,
    severity: AlertSeverity,
    message: str,
    action_url: str | None,
    details: dict,
    now: datetime,
) -> None:
    if _SEVERITY_RANK[severity] > _SEVERITY_RANK[existing.severity]:
        existing.severity = severity
    existing.message = message
    if action_url is not None:
        existing.action_url = action_url
    if details:
        merged = dict(existing.details or {})
        merged.update(details)
        existing.details = merged
    existing.last_seen_at = now
