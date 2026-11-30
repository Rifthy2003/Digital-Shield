"""
Connected Account Health Monitoring Service (Task 5.1).

Supported, verifiable signals only:
- OAuth connection status (`active` vs `disconnected`)
- Access token presence & expiry (`OAuthToken.expires_at`)
- Refresh token availability (`bool(OAuthToken.refresh_token_encrypted)`)
- Last successful token refresh (`OAuthToken.last_refreshed_at`, `last_refresh_status`)
- Token refresh success / permanent revocation (`invalid_grant`) / transient error
- Last health check, last successful check, and next scheduled check

Unsupported signals (never claimed):
- Private Google/Microsoft sign-in history, unknown login locations,
  active provider sessions/devices, provider MFA enrollment, or third-party app grants.
"""
from __future__ import annotations

import asyncio
import enum
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.crypto import TokenCryptoError
from app.models.alert import Alert, AlertCategory, AlertSeverity
from app.models.oauth import ConnectedAccount, OAuthToken
from app.services.alert_service import create_or_update_alert
from app.services.oauth_google import (
    EncryptedOAuthTokens,
    GoogleOAuthNotConfiguredError,
    GoogleOAuthService,
    GoogleTokenRefreshError,
)
from app.services.oauth_microsoft import (
    MicrosoftOAuthNotConfiguredError,
    MicrosoftOAuthService,
    MicrosoftTokenRefreshError,
)

logger = logging.getLogger(__name__)


class AccountHealthStatus(str, enum.Enum):
    HEALTHY = "healthy"
    WARNING = "warning"
    NEEDS_REAUTH = "needs_reauth"
    DISCONNECTED = "disconnected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ClaimedAccountHealthCheck:
    account_id: str
    user_id: str
    provider: str
    has_token: bool
    access_token_expires_at: datetime | None
    refresh_token_encrypted: str | None
    platform: str = "web"


@dataclass(frozen=True)
class AccountHealthCheckOutcome:
    health_status: str
    refresh_status: str | None = None
    error_code: str | None = None
    new_tokens: EncryptedOAuthTokens | None = None
    is_permanent_auth_failure: bool = False
    is_transient_failure: bool = False
    retry_after_seconds: int | None = None


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_permanent_refresh_error(
    message: str,
    *,
    status_code: int | None = None,
    error_code: str | None = None,
) -> bool:
    if status_code == 429 or (status_code is not None and status_code >= 500):
        return False
    lowered = f"{error_code or ''} {message}".lower()
    if any(
        marker in lowered
        for marker in ("invalid_grant", "unauthorized_client", "invalid_client", "revoked", "expired")
    ):
        return True
    if status_code in (401, 403):
        return True
    return False


def claim_due_connected_accounts(
    db: Session,
    *,
    worker_id: str,
    batch_size: int,
    lock_seconds: int,
    now: datetime | None = None,
) -> list[ClaimedAccountHealthCheck]:
    """
    Atomically claim a bounded batch of active connected accounts due for health
    checks using PostgreSQL `FOR UPDATE SKIP LOCKED` and release the transaction
    before any external provider HTTP calls.
    """
    current = _ensure_utc(now) or datetime.now(timezone.utc)
    query = (
        db.query(ConnectedAccount)
        .filter(
            ConnectedAccount.status == "active",
            ConnectedAccount.health_status != AccountHealthStatus.DISCONNECTED.value,
            ConnectedAccount.health_status != AccountHealthStatus.NEEDS_REAUTH.value,
            or_(
                ConnectedAccount.next_health_check_at.is_(None),
                ConnectedAccount.next_health_check_at <= current,
            ),
            or_(
                ConnectedAccount.health_locked_until.is_(None),
                ConnectedAccount.health_locked_until < current,
            ),
        )
        .order_by(ConnectedAccount.next_health_check_at.asc())
        .limit(max(1, batch_size))
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    accounts = query.all()
    if not accounts:
        db.rollback()
        return []

    lock_until = current + timedelta(seconds=max(1, lock_seconds))
    claimed: list[ClaimedAccountHealthCheck] = []
    for acc in accounts:
        acc.health_locked_by = worker_id
        acc.health_locked_until = lock_until
        token = acc.token
        claimed.append(
            ClaimedAccountHealthCheck(
                account_id=acc.id,
                user_id=acc.user_id,
                provider=acc.provider,
                platform=acc.platform or "web",
                has_token=token is not None,
                access_token_expires_at=_ensure_utc(token.expires_at) if token else None,
                refresh_token_encrypted=token.refresh_token_encrypted if token else None,
            )
        )

    db.commit()
    return claimed


def _evaluate_account_health_external(
    item: ClaimedAccountHealthCheck,
    *,
    google_service: GoogleOAuthService | None = None,
    microsoft_service: MicrosoftOAuthService | None = None,
    now: datetime | None = None,
) -> AccountHealthCheckOutcome:
    """
    Perform external provider refresh if needed, strictly outside any DB transaction.
    """
    settings = get_settings()
    current = _ensure_utc(now) or datetime.now(timezone.utc)

    if not item.has_token:
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.NEEDS_REAUTH.value,
            refresh_status="failed",
            error_code="missing_oauth_tokens",
            is_permanent_auth_failure=True,
        )

    refresh_cutoff = current + timedelta(seconds=settings.ACCOUNT_HEALTH_REFRESH_WINDOW_SECONDS)
    needs_refresh = (
        item.access_token_expires_at is None or item.access_token_expires_at <= refresh_cutoff
    )
    if not needs_refresh:
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.HEALTHY.value,
            refresh_status="skipped",
            error_code=None,
        )

    if not item.refresh_token_encrypted:
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.NEEDS_REAUTH.value,
            refresh_status="failed",
            error_code="missing_refresh_token",
            is_permanent_auth_failure=True,
        )

    try:
        if item.provider == "google":
            svc = google_service or GoogleOAuthService()
            new_tokens = asyncio.run(svc.refresh_access_token(item.refresh_token_encrypted))
            return AccountHealthCheckOutcome(
                health_status=AccountHealthStatus.HEALTHY.value,
                refresh_status="succeeded",
                new_tokens=new_tokens,
            )
        if item.provider == "microsoft":
            svc = microsoft_service or MicrosoftOAuthService()
            new_tokens = asyncio.run(
                svc.refresh_access_token(item.refresh_token_encrypted, platform=item.platform)
            )
            return AccountHealthCheckOutcome(
                health_status=AccountHealthStatus.HEALTHY.value,
                refresh_status="succeeded",
                new_tokens=new_tokens,
            )
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.UNKNOWN.value,
            error_code="unsupported_provider",
        )
    except (GoogleOAuthNotConfiguredError, MicrosoftOAuthNotConfiguredError):
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.WARNING.value,
            refresh_status="failed",
            error_code="provider_not_configured",
            is_transient_failure=True,
        )
    except (GoogleTokenRefreshError, MicrosoftTokenRefreshError) as exc:
        msg = str(exc)
        status_code = getattr(exc, "status_code", None)
        err_code = getattr(exc, "error_code", None)
        retry_after = getattr(exc, "retry_after_seconds", None)
        if _is_permanent_refresh_error(msg, status_code=status_code, error_code=err_code):
            return AccountHealthCheckOutcome(
                health_status=AccountHealthStatus.NEEDS_REAUTH.value,
                refresh_status="failed",
                error_code="refresh_token_revoked",
                is_permanent_auth_failure=True,
            )
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.WARNING.value,
            refresh_status="failed",
            error_code="provider_rate_limited" if status_code == 429 else "provider_refresh_failed",
            is_transient_failure=True,
            retry_after_seconds=retry_after,
        )
    except TokenCryptoError:
        return AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.NEEDS_REAUTH.value,
            refresh_status="failed",
            error_code="token_decryption_failed",
            is_permanent_auth_failure=True,
        )


def _emit_account_health_alert(
    db: Session,
    *,
    account: ConnectedAccount,
    outcome: AccountHealthCheckOutcome,
) -> None:
    provider_label = "Google" if account.provider == "google" else "Microsoft"
    if outcome.health_status == AccountHealthStatus.NEEDS_REAUTH.value:
        create_or_update_alert(
            db,
            user_id=account.user_id,
            severity=AlertSeverity.HIGH,
            category=AlertCategory.ACCOUNT,
            title=f"{provider_label} account requires reconnection",
            message=(
                f"Your connected {provider_label} account authorization has expired or was revoked. "
                "Reconnect it in Connected Accounts to restore verification."
            ),
            dedupe_key=f"account_reauth:{account.id}",
            action_url="/connected-accounts",
            details={
                "account_id": account.id,
                "provider": account.provider,
                "error_code": outcome.error_code,
            },
        )
    elif outcome.is_transient_failure and account.health_retry_count >= get_settings().ACCOUNT_HEALTH_MAX_RETRIES:
        create_or_update_alert(
            db,
            user_id=account.user_id,
            severity=AlertSeverity.MEDIUM,
            category=AlertCategory.ACCOUNT,
            title="Connected account health check failed",
            message=(
                f"Infora could not verify your connected {provider_label} account after repeated attempts. "
                "Review your connection in Connected Accounts."
            ),
            dedupe_key=f"account_health_error:{account.id}",
            action_url="/connected-accounts",
            details={
                "account_id": account.id,
                "provider": account.provider,
                "error_code": outcome.error_code,
            },
        )


def resolve_account_health_alerts(
    db: Session,
    *,
    user_id: str,
    account_id: str,
    now: datetime | None = None,
) -> int:
    """Resolve open account-health alerts for an account after recovery or reconnection."""
    resolved_at = (_ensure_utc(now) or datetime.now(timezone.utc)).replace(tzinfo=None)
    keys = (f"account_reauth:{account_id}", f"account_health_error:{account_id}")
    open_alerts = (
        db.query(Alert)
        .filter(
            Alert.user_id == user_id,
            Alert.dedupe_key.in_(keys),
            Alert.is_resolved.is_(False),
        )
        .all()
    )
    for alert in open_alerts:
        alert.is_resolved = True
        alert.resolved_at = resolved_at
    return len(open_alerts)


def apply_account_health_outcome(
    db: Session,
    *,
    account_id: str,
    outcome: AccountHealthCheckOutcome,
    now: datetime | None = None,
    expected_refresh_token_encrypted: str | None = None,
) -> bool:
    settings = get_settings()
    current = _ensure_utc(now) or datetime.now(timezone.utc)

    account = db.get(ConnectedAccount, account_id)
    if account is None:
        db.rollback()
        return False

    account.health_locked_by = None
    account.health_locked_until = None

    if account.status != "active":
        account.health_status = AccountHealthStatus.DISCONNECTED.value
        account.next_health_check_at = None
        db.commit()
        return False

    # Guard against overwriting newer tokens if another refresh/reconnect already rotated them.
    if (
        expected_refresh_token_encrypted is not None
        and account.token is not None
        and account.token.refresh_token_encrypted is not None
        and account.token.refresh_token_encrypted != expected_refresh_token_encrypted
    ):
        db.commit()
        return False

    account.last_health_check_at = current
    account.last_refresh_status = outcome.refresh_status
    account.last_error_code = outcome.error_code

    if outcome.health_status == AccountHealthStatus.HEALTHY.value:
        account.health_status = AccountHealthStatus.HEALTHY.value
        account.last_successful_health_check_at = current
        account.health_retry_count = 0
        account.next_health_check_at = current + timedelta(
            seconds=settings.ACCOUNT_HEALTH_CHECK_INTERVAL_SECONDS
        )
        if outcome.new_tokens is not None and account.token is not None:
            account.token.access_token_encrypted = outcome.new_tokens.access_token_encrypted
            if outcome.new_tokens.refresh_token_encrypted is not None:
                account.token.refresh_token_encrypted = outcome.new_tokens.refresh_token_encrypted
            account.token.encryption_key_id = outcome.new_tokens.encryption_key_id
            account.token.token_type = outcome.new_tokens.token_type
            account.token.expires_at = outcome.new_tokens.expires_at
            account.token.last_refreshed_at = current
            account.last_synced_at = current.replace(tzinfo=None)
        resolve_account_health_alerts(db, user_id=account.user_id, account_id=account.id, now=current)
        db.commit()
        return True

    if outcome.is_permanent_auth_failure:
        account.health_status = AccountHealthStatus.NEEDS_REAUTH.value
        account.next_health_check_at = None
        _emit_account_health_alert(db, account=account, outcome=outcome)
        db.commit()
        return True

    # Transient failure -> bounded exponential backoff (respecting provider Retry-After when larger)
    account.health_retry_count = int(account.health_retry_count or 0) + 1
    account.health_status = AccountHealthStatus.WARNING.value
    if account.health_retry_count >= settings.ACCOUNT_HEALTH_MAX_RETRIES:
        account.next_health_check_at = None
    else:
        backoff = min(
            settings.ACCOUNT_HEALTH_RETRY_BASE_SECONDS * (2 ** max(0, account.health_retry_count - 1)),
            settings.ACCOUNT_HEALTH_RETRY_MAX_SECONDS,
        )
        if outcome.retry_after_seconds is not None:
            delay = min(
                max(backoff, outcome.retry_after_seconds),
                settings.ACCOUNT_HEALTH_RETRY_MAX_SECONDS,
            )
        else:
            delay = backoff
        account.next_health_check_at = current + timedelta(seconds=delay)
    _emit_account_health_alert(db, account=account, outcome=outcome)
    db.commit()
    return True


def run_account_health_checks(
    db: Session,
    *,
    worker_id: str = "worker",
    google_service: GoogleOAuthService | None = None,
    microsoft_service: MicrosoftOAuthService | None = None,
) -> int:
    """
    Claim due connected accounts, verify/refresh tokens outside open DB transactions,
    and persist health states and deduplicated alerts.
    """
    settings = get_settings()
    claimed = claim_due_connected_accounts(
        db,
        worker_id=worker_id,
        batch_size=settings.ACCOUNT_HEALTH_BATCH_SIZE,
        lock_seconds=settings.ACCOUNT_HEALTH_LOCK_SECONDS,
    )
    if not claimed:
        return 0

    processed = 0
    for item in claimed:
        outcome = _evaluate_account_health_external(
            item,
            google_service=google_service,
            microsoft_service=microsoft_service,
        )
        if apply_account_health_outcome(
            db,
            account_id=item.account_id,
            outcome=outcome,
            expected_refresh_token_encrypted=item.refresh_token_encrypted,
        ):
            processed += 1

    logger.info("connected_account_health_batch_finished processed=%d", processed)
    return processed
