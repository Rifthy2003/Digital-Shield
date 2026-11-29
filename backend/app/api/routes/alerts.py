from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import CurrentUser
from app.database import get_db
from app.models.alert import Alert
from app.schemas.alert import AlertResponse

router = APIRouter(prefix="/alerts", tags=["alerts"])


def serialize_alert(a: Alert) -> AlertResponse:
    return AlertResponse(
        id=a.id,
        severity=a.severity.value,
        category=a.category.value,
        title=a.title,
        message=a.message,
        action_url=a.action_url,
        details=a.details or {},
        is_read=a.is_read,
        is_resolved=a.is_resolved,
        created_at=a.created_at.isoformat(),
        last_seen_at=a.last_seen_at.isoformat() if a.last_seen_at else None,
        resolved_at=a.resolved_at.isoformat() if a.resolved_at else None,
    )


@router.get("", response_model=list[AlertResponse])
def list_alerts(user: CurrentUser, db: Session = Depends(get_db)):
    alerts = db.query(Alert).filter(Alert.user_id == user.id).order_by(Alert.created_at.desc()).all()
    return [serialize_alert(a) for a in alerts]


def _get_owned_alert(alert_id: str, user, db: Session) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None or alert.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.post("/{alert_id}/read", response_model=AlertResponse)
def mark_read(alert_id: str, user: CurrentUser, db: Session = Depends(get_db)):
    alert = _get_owned_alert(alert_id, user, db)
    alert.is_read = True
    db.commit()
    return serialize_alert(alert)


@router.post("/{alert_id}/resolve", response_model=AlertResponse)
def mark_resolved(alert_id: str, user: CurrentUser, db: Session = Depends(get_db)):
    alert = _get_owned_alert(alert_id, user, db)
    if not alert.is_resolved:
        alert.is_resolved = True
        alert.resolved_at = datetime.utcnow()
        db.commit()
    return serialize_alert(alert)
