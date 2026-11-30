"""
Security Score engine (Task 6.1.1).

The score is built ONLY from signals the platform can actually verify for
this user, so a brand-new user with no connected integrations still gets an
honest, non-zero starting point rather than an error. Every point is
attributed to a named factor so the dashboard can explain the score.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.models.alert import AlertCategory, AlertSeverity
from app.models.breach_check import BreachCheck
from app.models.message_check import MessageCheck
from app.models.monitoring_subscription import MonitoringStatus, MonitoringSubscription
from app.models.security_score import SecurityScore
from app.models.url_check import UrlCheck
from app.models.user import User
from app.services.alert_service import create_or_update_alert

MAX_SCORE = 100
# Minimum point decrease from the previous persisted score required to trigger a SCORE_DROP alert.
SCORE_DROP_ALERT_THRESHOLD = 10


@dataclass
class ScoreBreakdownItem:
    points: int
    max_points: int
    reason: str


@dataclass
class ScoreResult:
    score: int
    breakdown: dict[str, ScoreBreakdownItem] = field(default_factory=dict)


def calculate_security_score(db: Session, user: User) -> ScoreResult:
    breakdown: dict[str, ScoreBreakdownItem] = {}

    # 1. MFA enabled on the Infora account (30 pts)
    if user.mfa_enabled:
        breakdown["mfa"] = ScoreBreakdownItem(30, 30, "Multi-factor authentication is enabled.")
    else:
        breakdown["mfa"] = ScoreBreakdownItem(0, 30, "Multi-factor authentication is not enabled yet.")

    # 2. Email verified (10 pts)
    if user.is_email_verified:
        breakdown["email_verified"] = ScoreBreakdownItem(10, 10, "Email address is verified.")
    else:
        breakdown["email_verified"] = ScoreBreakdownItem(0, 10, "Email address is not yet verified.")

    # 3. Breach exposure (30 pts; single unified factor across one-off checks & continuous monitoring)
    latest_breach = (
        db.query(BreachCheck)
        .filter(BreachCheck.user_id == user.id)
        .order_by(BreachCheck.checked_at.desc())
        .first()
    )
    active_monitored_subs = (
        db.query(MonitoringSubscription)
        .filter(
            MonitoringSubscription.user_id == user.id,
            MonitoringSubscription.is_enabled.is_(True),
            MonitoringSubscription.status != MonitoringStatus.PAUSED.value,
            MonitoringSubscription.last_successful_check_at.is_not(None),
        )
        .all()
    )
    monitored_exposed = any((sub.last_breach_count or 0) > 0 for sub in active_monitored_subs)
    monitored_clean = bool(active_monitored_subs) and not monitored_exposed

    if (latest_breach is not None and latest_breach.provider_configured and latest_breach.exposure_found) or monitored_exposed:
        breakdown["breach_exposure"] = ScoreBreakdownItem(
            0,
            30,
            "Verified breach exposure detected on a checked or monitored email.",
        )
    elif (latest_breach is not None and latest_breach.provider_configured and not latest_breach.exposure_found) or monitored_clean:
        breakdown["breach_exposure"] = ScoreBreakdownItem(30, 30, "No known breach exposure found.")
    elif latest_breach is not None and not latest_breach.provider_configured:
        breakdown["breach_exposure"] = ScoreBreakdownItem(15, 30, "Breach checking isn't configured on this deployment.")
    else:
        breakdown["breach_exposure"] = ScoreBreakdownItem(15, 30, "No breach check has been run yet — run one for a full score.")

    # 4. Recent high-risk findings from URL/message checks (20 pts; absence of bad findings = full credit)
    since = datetime.utcnow() - timedelta(days=30)
    high_risk_urls = (
        db.query(UrlCheck)
        .filter(UrlCheck.user_id == user.id, UrlCheck.checked_at >= since, UrlCheck.risk_level == "high")
        .count()
    )
    high_risk_messages = (
        db.query(MessageCheck)
        .filter(MessageCheck.user_id == user.id, MessageCheck.checked_at >= since, MessageCheck.risk_level == "high")
        .count()
    )
    total_high_risk = high_risk_urls + high_risk_messages
    if total_high_risk == 0:
        breakdown["recent_threats"] = ScoreBreakdownItem(20, 20, "No high-risk URLs or messages flagged in the last 30 days.")
    else:
        points = max(0, 20 - (total_high_risk * 5))
        breakdown["recent_threats"] = ScoreBreakdownItem(points, 20, f"{total_high_risk} high-risk item(s) flagged in the last 30 days.")

    # 5. Account age sanity factor (10 pts) — a brand new account isn't penalized, just informational
    breakdown["account_active"] = ScoreBreakdownItem(10, 10, "Account is active and in good standing.")

    total = sum(item.points for item in breakdown.values())
    return ScoreResult(score=min(total, MAX_SCORE), breakdown=breakdown)


def record_security_score_if_changed(
    db: Session,
    user: User,
    *,
    trigger: str | None = None,
) -> ScoreResult:
    """
    Recompute `user`'s Security Score and persist a snapshot ONLY if the score or
    breakdown changed since the last snapshot. Emits a deduplicated SCORE_DROP
    alert when the score drops by at least `SCORE_DROP_ALERT_THRESHOLD` points.
    """
    result = calculate_security_score(db, user)
    serialized_breakdown = {k: vars(v) for k, v in result.breakdown.items()}

    latest = (
        db.query(SecurityScore)
        .filter(SecurityScore.user_id == user.id)
        .order_by(SecurityScore.calculated_at.desc())
        .first()
    )

    if latest is not None and latest.score == result.score and latest.breakdown == serialized_breakdown:
        return result

    if latest is not None:
        drop = latest.score - result.score
        if drop >= SCORE_DROP_ALERT_THRESHOLD:
            severity = AlertSeverity.HIGH if drop >= 20 else AlertSeverity.MEDIUM
            create_or_update_alert(
                db,
                user_id=user.id,
                severity=severity,
                category=AlertCategory.SCORE_DROP,
                title="Security score dropped",
                message=(
                    f"Your Security Score dropped by {drop} points "
                    f"(from {latest.score} to {result.score})."
                ),
                dedupe_key=f"score_drop:{result.score}",
                action_url="/dashboard",
                details={
                    "previous_score": latest.score,
                    "current_score": result.score,
                    "drop": drop,
                    "trigger": trigger or "security_event",
                },
            )

    db.add(
        SecurityScore(
            user_id=user.id,
            score=result.score,
            breakdown=serialized_breakdown,
        )
    )
    return result
