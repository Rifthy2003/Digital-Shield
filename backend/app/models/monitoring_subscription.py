"""
Continuous Breach Monitoring subscription database model (Task 4.1).

Privacy & security design:
- Monitored email addresses are encrypted at rest with the existing `TokenCipher`
  (`get_token_cipher()`) and never stored in plaintext.
- Lookups and duplicate prevention use `hash_identifier(email)` (SHA-256 of
  stripped, lowercased email).
- Explicit user consent (`consent_given = True` and `consent_at IS NOT NULL`) is
  enforced at the database level via a CHECK constraint.
- Duplicate active subscriptions for the same `(user_id, email_hash)` are
  prevented by the partial unique index `uq_monitoring_subscriptions_active_user_email`,
  while paused subscriptions do not block creating a new active subscription.
- `last_breach_fingerprints` stores deterministic SHA-256 fingerprints of
  `(breach_name, breach_date)` rather than raw HIBP payloads, enabling detection
  of newly discovered breaches even when total breach count is unchanged.
"""
from __future__ import annotations

import enum
import hashlib
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.crypto import TokenCipher, get_token_cipher
from app.core.security import hash_identifier
from app.database import Base

if TYPE_CHECKING:
    from app.models.user import User


class MonitoringStatus(str, enum.Enum):
    PENDING = "pending"
    ACTIVE = "active"
    PAUSED = "paused"
    ERROR = "error"
    NEEDS_ATTENTION = "needs_attention"


class MonitoringSource(str, enum.Enum):
    MANUAL = "manual"


VALID_MONITORING_STATUSES = tuple(s.value for s in MonitoringStatus)
VALID_MONITORING_SOURCES = tuple(s.value for s in MonitoringSource)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def normalize_monitored_email(email: str) -> str:
    """Normalize an email address for deterministic hashing (strip + lowercase)."""
    cleaned = email.strip().lower()
    if not cleaned or "@" not in cleaned:
        raise ValueError("A valid email address is required for monitoring.")
    return cleaned


def hash_monitored_email(email: str) -> str:
    """Compute the normalized SHA-256 identifier hash using the project's `hash_identifier`."""
    return hash_identifier(normalize_monitored_email(email))


def encrypt_monitored_email(email: str, cipher: TokenCipher | None = None) -> tuple[str, str]:
    """
    Encrypt a normalized email address using `TokenCipher`.
    Returns `(ciphertext, key_id)`.
    """
    active_cipher = cipher or get_token_cipher()
    normalized = normalize_monitored_email(email)
    return active_cipher.encrypt(normalized), active_cipher.key_id


def decrypt_monitored_email(encrypted_email: str, cipher: TokenCipher | None = None) -> str:
    """Decrypt a stored `encrypted_email` using `TokenCipher`."""
    active_cipher = cipher or get_token_cipher()
    return active_cipher.decrypt(encrypted_email)


def mask_email(email: str) -> str:
    """
    Mask an email address for safe API/UI display only (never a substitute for encryption).
    Examples:
    - `rifthy@example.com` -> `r***y@example.com`
    - `user@gmail.com` -> `u***@gmail.com`
    """
    normalized = normalize_monitored_email(email)
    local, domain = normalized.split("@", 1)
    if len(local) <= 1:
        masked_local = f"{local[0]}***"
    elif len(local) <= 4:
        masked_local = f"{local[0]}***"
    else:
        masked_local = f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


def compute_breach_fingerprint(breach_name: str, breach_date: str | None = None) -> str:
    """
    Compute a stable, privacy-preserving SHA-256 fingerprint for a breach record
    from its canonical identifier (`Name`) and `BreachDate`.
    """
    canonical_name = breach_name.strip().lower()
    canonical_date = (breach_date or "").strip()
    if not canonical_name:
        raise ValueError("Breach name must be non-empty.")
    payload = f"{canonical_name}|{canonical_date}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_breach_fingerprints(breaches: list[dict]) -> list[str]:
    """Return sorted unique breach fingerprints from HIBP-style breach dictionaries."""
    fps = {
        compute_breach_fingerprint(str(b.get("Name", "")), b.get("BreachDate"))
        for b in breaches
        if b.get("Name")
    }
    return sorted(fps)


class MonitoringSubscription(Base):
    """User-consented continuous email breach monitoring subscription."""

    __tablename__ = "monitoring_subscriptions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'active', 'paused', 'error', 'needs_attention')",
            name="ck_monitoring_subscriptions_valid_status",
        ),
        CheckConstraint(
            "source IN ('manual')",
            name="ck_monitoring_subscriptions_valid_source",
        ),
        CheckConstraint(
            "length(email_hash) = 64",
            name="ck_monitoring_subscriptions_email_hash_len",
        ),
        CheckConstraint(
            "consent_given AND consent_at IS NOT NULL",
            name="ck_monitoring_subscriptions_valid_consent",
        ),
        Index(
            "ix_monitoring_subscriptions_user_email",
            "user_id",
            "email_hash",
        ),
        Index(
            "ix_monitoring_subscriptions_enabled_next_check",
            "is_enabled",
            "status",
            "next_check_at",
        ),
        Index(
            "uq_monitoring_subscriptions_active_user_email",
            "user_id",
            "email_hash",
            unique=True,
            sqlite_where=text("is_enabled = 1 AND status != 'paused'"),
            postgresql_where=text("is_enabled IS TRUE AND status != 'paused'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    encrypted_email: Mapped[str] = mapped_column(Text, nullable=False)
    encryption_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(
        String(32),
        default=MonitoringSource.MANUAL.value,
        nullable=False,
    )
    consent_given: Mapped[bool] = mapped_column(Boolean, nullable=False)
    consent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        default=MonitoringStatus.PENDING.value,
        nullable=False,
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_successful_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_breach_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_breach_fingerprints: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    pending_new_fingerprints: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    acknowledged_breach_fingerprints: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processing_locked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    processing_locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    user: Mapped["User"] = relationship(back_populates="monitoring_subscriptions")
