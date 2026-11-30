"""
Continuous Breach Monitoring API routes (Task 4.2).

Security & privacy guarantees:
- All endpoints require an authenticated `CurrentUser`.
- User ownership (`user_id == user.id`) is enforced in every query (IDOR-safe 404).
- Explicit `consent_given=True` is required before creating or resuming monitoring.
- Plaintext email addresses are never persisted or logged; only `TokenCipher`
  ciphertext and `hash_identifier(email)` are stored.
- API responses return `masked_email` only and never expose `email_hash` or
  `encrypted_email`.
- HIBP provider configuration status is reported honestly via `capability`.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.crypto import TokenCryptoError, TokenEncryptionConfigError, get_token_cipher
from app.core.rate_limit import limiter
from app.core.rbac import CurrentUser
from app.database import get_db
from app.models.monitoring_subscription import (
    MonitoringSource,
    MonitoringStatus,
    MonitoringSubscription,
    decrypt_monitored_email,
    encrypt_monitored_email,
    hash_monitored_email,
    mask_email,
)
from app.schemas.monitoring import (
    MonitoringCapabilityResponse,
    MonitoringSubscriptionCreateRequest,
    MonitoringSubscriptionListResponse,
    MonitoringSubscriptionResponse,
)
from app.utils.audit import record_audit_event

router = APIRouter(prefix="/monitoring", tags=["monitoring"])


def get_monitoring_capability() -> MonitoringCapabilityResponse:
    settings = get_settings()
    configured = bool(settings.HIBP_API_KEY and settings.HIBP_API_KEY.strip())
    if configured:
        return MonitoringCapabilityResponse(
            hibp_configured=True,
            monitoring_operational=True,
            message="Continuous breach monitoring is configured.",
        )
    return MonitoringCapabilityResponse(
        hibp_configured=False,
        monitoring_operational=False,
        message=(
            "Continuous breach monitoring is not operational because HIBP_API_KEY is not "
            "configured. Your subscription is saved, but automated checks will not run "
            "until a breach provider key is configured."
        ),
    )


def _safe_masked_email(sub: MonitoringSubscription) -> str:
    try:
        cipher = get_token_cipher()
        plaintext = decrypt_monitored_email(sub.encrypted_email, cipher=cipher)
        return mask_email(plaintext)
    except (TokenCryptoError, ValueError):
        return "[unavailable]"


def _serialize_subscription(
    sub: MonitoringSubscription,
    *,
    capability: MonitoringCapabilityResponse,
    masked_email_override: str | None = None,
) -> MonitoringSubscriptionResponse:
    return MonitoringSubscriptionResponse(
        id=sub.id,
        masked_email=masked_email_override or _safe_masked_email(sub),
        source=sub.source,
        status=sub.status,
        is_enabled=sub.is_enabled,
        consent_given=sub.consent_given,
        consent_at=sub.consent_at,
        last_checked_at=sub.last_checked_at,
        last_successful_check_at=sub.last_successful_check_at,
        next_check_at=sub.next_check_at,
        last_breach_count=sub.last_breach_count,
        last_error_code=sub.last_error_code,
        created_at=sub.created_at,
        updated_at=sub.updated_at,
        capability=capability,
    )


def _get_owned_subscription(
    db: Session,
    *,
    user_id: str,
    subscription_id: str,
) -> MonitoringSubscription:
    sub = (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.id == subscription_id,
            MonitoringSubscription.user_id == user_id,
        )
        .first()
    )
    if sub is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Monitoring subscription not found.",
        )
    return sub


@router.post(
    "/subscriptions",
    response_model=MonitoringSubscriptionResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("10/minute")
def create_monitoring_subscription(
    request: Request,
    payload: MonitoringSubscriptionCreateRequest,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """Register an email address for continuous breach monitoring with explicit consent."""
    if not payload.consent_given:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit user consent is required before enabling breach monitoring.",
        )

    try:
        email_hash = hash_monitored_email(payload.email)
        encrypted_email, key_id = encrypt_monitored_email(payload.email)
        masked = mask_email(payload.email)
    except TokenEncryptionConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Monitoring encryption is not configured on this server.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid email address.",
        ) from exc

    existing = (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.user_id == user.id,
            MonitoringSubscription.email_hash == email_hash,
            MonitoringSubscription.is_enabled.is_(True),
            MonitoringSubscription.status != MonitoringStatus.PAUSED.value,
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active monitoring subscription already exists for this email address.",
        )

    now = datetime.now(timezone.utc)
    sub = MonitoringSubscription(
        user_id=user.id,
        email_hash=email_hash,
        encrypted_email=encrypted_email,
        encryption_key_id=key_id,
        source=MonitoringSource.MANUAL.value,
        consent_given=True,
        consent_at=now,
        is_enabled=True,
        status=MonitoringStatus.PENDING.value,
        next_check_at=now,
        last_breach_fingerprints=[],
    )
    db.add(sub)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active monitoring subscription already exists for this email address.",
        ) from exc
    db.refresh(sub)

    capability = get_monitoring_capability()
    record_audit_event(
        db,
        actor_id=user.id,
        action="monitoring.subscription_created",
        resource=sub.id,
        details={
            "source": sub.source,
            "consent_given": True,
            "consent_at": now.isoformat(),
            "hibp_configured": capability.hibp_configured,
        },
        request=request,
    )
    return _serialize_subscription(sub, capability=capability, masked_email_override=masked)


@router.get("/subscriptions", response_model=MonitoringSubscriptionListResponse)
@limiter.limit("30/minute")
def list_monitoring_subscriptions(
    request: Request,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """List continuous breach monitoring subscriptions owned by the authenticated user."""
    capability = get_monitoring_capability()
    subs = (
        db.query(MonitoringSubscription)
        .filter(MonitoringSubscription.user_id == user.id)
        .order_by(MonitoringSubscription.created_at.desc())
        .all()
    )
    return MonitoringSubscriptionListResponse(
        capability=capability,
        subscriptions=[_serialize_subscription(sub, capability=capability) for sub in subs],
    )


@router.get("/subscriptions/{subscription_id}", response_model=MonitoringSubscriptionResponse)
@limiter.limit("30/minute")
def get_monitoring_subscription(
    request: Request,
    subscription_id: str,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """Fetch a single monitoring subscription owned by the authenticated user."""
    sub = _get_owned_subscription(db, user_id=user.id, subscription_id=subscription_id)
    capability = get_monitoring_capability()
    return _serialize_subscription(sub, capability=capability)


@router.post("/subscriptions/{subscription_id}/pause", response_model=MonitoringSubscriptionResponse)
@limiter.limit("20/minute")
def pause_monitoring_subscription(
    request: Request,
    subscription_id: str,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """Pause continuous breach monitoring while preserving breach history."""
    sub = _get_owned_subscription(db, user_id=user.id, subscription_id=subscription_id)
    prev_status = sub.status
    sub.is_enabled = False
    sub.status = MonitoringStatus.PAUSED.value
    sub.next_check_at = None
    db.commit()
    db.refresh(sub)

    record_audit_event(
        db,
        actor_id=user.id,
        action="monitoring.subscription_paused",
        resource=sub.id,
        details={"previous_status": prev_status},
        request=request,
    )
    capability = get_monitoring_capability()
    return _serialize_subscription(sub, capability=capability)


@router.post("/subscriptions/{subscription_id}/resume", response_model=MonitoringSubscriptionResponse)
@limiter.limit("20/minute")
def resume_monitoring_subscription(
    request: Request,
    subscription_id: str,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """Resume a paused monitoring subscription if valid consent remains recorded."""
    sub = _get_owned_subscription(db, user_id=user.id, subscription_id=subscription_id)
    if not sub.consent_given or sub.consent_at is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Valid consent is required to resume monitoring.",
        )

    now = datetime.now(timezone.utc)
    sub.is_enabled = True
    sub.status = MonitoringStatus.PENDING.value
    sub.next_check_at = now
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Another active monitoring subscription already exists for this email address.",
        ) from exc
    db.refresh(sub)

    record_audit_event(
        db,
        actor_id=user.id,
        action="monitoring.subscription_resumed",
        resource=sub.id,
        details={"status": sub.status},
        request=request,
    )
    capability = get_monitoring_capability()
    return _serialize_subscription(sub, capability=capability)


@router.delete(
    "/subscriptions/{subscription_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
@limiter.limit("20/minute")
def delete_monitoring_subscription(
    request: Request,
    subscription_id: str,
    user: CurrentUser,
    db: Session = Depends(get_db),
):
    """Permanently delete a monitoring subscription owned by the authenticated user."""
    sub = _get_owned_subscription(db, user_id=user.id, subscription_id=subscription_id)
    db.delete(sub)
    db.commit()

    record_audit_event(
        db,
        actor_id=user.id,
        action="monitoring.subscription_deleted",
        resource=subscription_id,
        details={},
        request=request,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
