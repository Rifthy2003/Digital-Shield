from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.routes.alerts import serialize_alert
from app.core.rbac import CurrentUser
from app.database import get_db
from app.models.alert import Alert, AlertSeverity
from app.schemas.alert import DashboardResponse
from app.services.security_score import record_security_score_if_changed

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _build_recommendations(breakdown: dict) -> list[str]:
    recs = []
    for key, item in breakdown.items():
        if item.points < item.max_points:
            recs.append(item.reason)
    return recs


@router.get("", response_model=DashboardResponse)
def get_dashboard(user: CurrentUser, db: Session = Depends(get_db)):
    result = record_security_score_if_changed(db, user, trigger="dashboard")
    db.commit()

    alerts_query = db.query(Alert).filter(Alert.user_id == user.id, Alert.is_resolved.is_(False))
    alerts_summary = {
        "high": alerts_query.filter(Alert.severity == AlertSeverity.HIGH).count(),
        "medium": alerts_query.filter(Alert.severity == AlertSeverity.MEDIUM).count(),
        "info": alerts_query.filter(Alert.severity == AlertSeverity.INFO).count(),
    }
    recent_alerts = alerts_query.order_by(Alert.created_at.desc()).limit(5).all()

    return DashboardResponse(
        score=result.score,
        score_breakdown={k: vars(v) for k, v in result.breakdown.items()},
        alerts_summary=alerts_summary,
        recent_alerts=[serialize_alert(a) for a in recent_alerts],
        recommendations=_build_recommendations(result.breakdown),
        demo_data_notice=None,  # all figures above are live-calculated, never simulated
    )
