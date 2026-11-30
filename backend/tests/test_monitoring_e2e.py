from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet

from app.config import get_settings
from app.models.alert import Alert, AlertCategory
from app.models.monitoring_subscription import MonitoringSubscription
from app.models.user import User
from app.services.breach_provider import HibpMonitoringOutcome
from app.services.monitoring_alerts import process_pending_breach_alerts
from app.services.monitoring_worker import run_hibp_monitoring_batch


@pytest.fixture
def e2e_env(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key-e2e")
    monkeypatch.setenv("HIBP_RATE_LIMIT_DELAY_SECONDS", "0")
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def test_full_end_to_end_monitoring_workflow(client, db_session, auth_headers, e2e_env):
    user = db_session.query(User).filter(User.email == "test.user@example.com").one()

    # 1-3. Register email with explicit consent via API
    create_resp = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "E2E.Citizen@Example.COM", "consent_given": True},
        headers=auth_headers,
    )
    assert create_resp.status_code == 201
    sub_id = create_resp.json()["id"]
    assert create_resp.json()["masked_email"] == "e***n@example.com"
    assert create_resp.json()["status"] == "pending"

    # Dashboard before first check: partial breach score (15/30)
    dash_before = client.get("/api/v1/dashboard", headers=auth_headers)
    assert dash_before.status_code == 200
    assert dash_before.json()["score_breakdown"]["breach_exposure"]["points"] == 15

    # 4-6. Worker runs first HIBP check -> establishes baseline (no alert)
    class _BaselineProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(
                outcome="success",
                breaches=[{"Name": "OldBreach", "BreachDate": "2023-01-01"}],
            )

    assert run_hibp_monitoring_batch(db_session, worker_id="w-e2e", provider=_BaselineProvider()) == 1
    assert process_pending_breach_alerts(db_session) == 0
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 0

    # 7-9. Worker runs second HIBP check -> detects new breach -> alert processor creates alert
    sub = db_session.get(MonitoringSubscription, sub_id)
    sub.next_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db_session.commit()

    class _NewBreachProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(
                outcome="success",
                breaches=[
                    {"Name": "OldBreach", "BreachDate": "2023-01-01"},
                    {"Name": "NewBreach2026", "BreachDate": "2026-01-15"},
                ],
            )

    assert run_hibp_monitoring_batch(db_session, worker_id="w-e2e", provider=_NewBreachProvider()) == 1
    assert process_pending_breach_alerts(db_session) == 1

    # 10-11. Dashboard & Alerts reflect verified breach exposure & new alert
    dash_after = client.get("/api/v1/dashboard", headers=auth_headers)
    assert dash_after.status_code == 200
    assert dash_after.json()["score_breakdown"]["breach_exposure"]["points"] == 0
    assert any(a["category"] == "breach_exposure" for a in dash_after.json()["recent_alerts"])

    list_subs = client.get("/api/v1/monitoring/subscriptions", headers=auth_headers)
    assert list_subs.status_code == 200
    assert list_subs.json()["subscriptions"][0]["last_breach_count"] == 2
    assert list_subs.json()["subscriptions"][0]["status"] == "active"

    # 12. Pause, resume, and delete subscription
    assert client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/pause", headers=auth_headers).json()["status"] == "paused"
    assert client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/resume", headers=auth_headers).json()["status"] == "pending"
    assert client.delete(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=auth_headers).status_code == 204
    assert client.get(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=auth_headers).status_code == 404


def test_subscription_paused_or_deleted_during_http_request(client, db_session, auth_headers, e2e_env):
    # Case A: Paused mid-flight while HIBP HTTP request is executing
    r1 = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "pause.midflight@example.com", "consent_given": True},
        headers=auth_headers,
    )
    sub1_id = r1.json()["id"]

    class _PauseMidFlightProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            sub = db_session.get(MonitoringSubscription, sub1_id)
            sub.is_enabled = False
            sub.status = "paused"
            sub.next_check_at = None
            db_session.commit()
            return HibpMonitoringOutcome(
                outcome="success",
                breaches=[{"Name": "LateBreach", "BreachDate": "2026-02-01"}],
            )

    processed_pause = run_hibp_monitoring_batch(db_session, worker_id="w-race", provider=_PauseMidFlightProvider())
    assert processed_pause == 0
    sub1 = db_session.get(MonitoringSubscription, sub1_id)
    assert sub1.status == "paused"
    assert sub1.is_enabled is False
    assert sub1.processing_locked_by is None
    assert sub1.last_breach_count is None

    # Case B: Deleted mid-flight while HIBP HTTP request is executing
    r2 = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "delete.midflight@example.com", "consent_given": True},
        headers=auth_headers,
    )
    sub2_id = r2.json()["id"]

    class _DeleteMidFlightProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            sub = db_session.get(MonitoringSubscription, sub2_id)
            db_session.delete(sub)
            db_session.commit()
            return HibpMonitoringOutcome(outcome="success", breaches=[])

    processed_del = run_hibp_monitoring_batch(db_session, worker_id="w-race", provider=_DeleteMidFlightProvider())
    assert processed_del == 0
    assert db_session.get(MonitoringSubscription, sub2_id) is None
