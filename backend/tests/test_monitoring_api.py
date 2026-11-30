import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.models.audit_log import AuditLog
from app.models.monitoring_subscription import (
    MonitoringStatus,
    MonitoringSubscription,
    encrypt_monitored_email,
    hash_monitored_email,
    mask_email,
)
from app.models.user import User


@pytest.fixture
def monitoring_key(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def _register_and_login(client, email: str, password: str = "CorrectHorse123Battery") -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Monitor User"},
    )
    assert reg.status_code == 201, reg.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_mask_email_examples():
    assert mask_email("rifthy@example.com") == "r***y@example.com"
    assert mask_email("user@gmail.com") == "u***@gmail.com"
    assert mask_email("  Alice.Citizen@Example.ORG ") == "a***n@example.org"


def test_unauthorized_access_rejected(client):
    assert client.post("/api/v1/monitoring/subscriptions", json={"email": "a@example.com", "consent_given": True}).status_code == 401
    assert client.get("/api/v1/monitoring/subscriptions").status_code == 401
    assert client.get("/api/v1/monitoring/subscriptions/some-id").status_code == 401
    assert client.post("/api/v1/monitoring/subscriptions/some-id/pause").status_code == 401
    assert client.post("/api/v1/monitoring/subscriptions/some-id/resume").status_code == 401
    assert client.delete("/api/v1/monitoring/subscriptions/some-id").status_code == 401


def test_create_subscription_consent_validation_and_hibp_capability(client, db_session, auth_headers, monitoring_key):
    # Invalid email -> 422
    bad_email = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "not-an-email", "consent_given": True},
        headers=auth_headers,
    )
    assert bad_email.status_code == 422

    # Missing consent -> 400
    no_consent = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "citizen.alpha@example.com", "consent_given": False},
        headers=auth_headers,
    )
    assert no_consent.status_code == 400

    # Valid creation
    resp = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "Rifthy@Example.com", "consent_given": True},
        headers=auth_headers,
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()

    assert body["masked_email"] == "r***y@example.com"
    assert body["status"] == "pending"
    assert body["is_enabled"] is True
    assert body["consent_given"] is True
    assert body["consent_at"] is not None
    assert body["next_check_at"] is not None
    # HIBP unconfigured -> honest capability reporting
    assert body["capability"]["hibp_configured"] is False
    assert body["capability"]["monitoring_operational"] is False
    assert "not operational" in body["capability"]["message"].lower()

    # Never expose encrypted_email, email_hash, or plaintext email
    assert "encrypted_email" not in body
    assert "email_hash" not in body
    assert "rifthy@example.com" not in resp.text.lower()

    # Verify DB stores only hash + ciphertext, no plaintext
    row = db_session.get(MonitoringSubscription, body["id"])
    assert row is not None
    assert "rifthy" not in row.encrypted_email.lower()
    assert row.email_hash == hash_monitored_email("rifthy@example.com")

    # Duplicate active subscription -> 409 Conflict
    dup = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "  rifthy@example.com ", "consent_given": True},
        headers=auth_headers,
    )
    assert dup.status_code == 409

    # Audit log created without plaintext email
    audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "monitoring.subscription_created", AuditLog.resource == body["id"])
        .first()
    )
    assert audit is not None
    assert "rifthy" not in str(audit.details).lower()


def test_hibp_configured_capability_status(client, auth_headers, monitoring_key, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "fake-hibp-key-for-test")
    get_settings.cache_clear()
    resp = client.get("/api/v1/monitoring/subscriptions", headers=auth_headers)
    assert resp.status_code == 200
    cap = resp.json()["capability"]
    assert cap["hibp_configured"] is True
    assert cap["monitoring_operational"] is True


def test_ownership_isolation_pause_resume_and_delete(client, db_session, auth_headers, monitoring_key):
    # User A creates subscription
    create_resp = client.post(
        "/api/v1/monitoring/subscriptions",
        json={"email": "user.one@example.com", "consent_given": True},
        headers=auth_headers,
    )
    assert create_resp.status_code == 201
    sub_id = create_resp.json()["id"]

    # Seed breach history on the record to ensure pause preserves it
    sub = db_session.get(MonitoringSubscription, sub_id)
    sub.last_breach_count = 3
    sub.last_breach_fingerprints = ["fp1", "fp2", "fp3"]
    sub.status = MonitoringStatus.ACTIVE.value
    db_session.commit()

    # User B cannot list, view, pause, resume, or delete User A's subscription
    user_b_headers = _register_and_login(client, "other.citizen@example.com")
    list_b = client.get("/api/v1/monitoring/subscriptions", headers=user_b_headers)
    assert list_b.status_code == 200
    assert list_b.json()["subscriptions"] == []

    assert client.get(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=user_b_headers).status_code == 404
    assert client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/pause", headers=user_b_headers).status_code == 404
    assert client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/resume", headers=user_b_headers).status_code == 404
    assert client.delete(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=user_b_headers).status_code == 404

    # User A lists and views detail
    list_a = client.get("/api/v1/monitoring/subscriptions", headers=auth_headers)
    assert list_a.status_code == 200
    assert len(list_a.json()["subscriptions"]) == 1
    assert "encrypted_email" not in list_a.text
    assert "email_hash" not in list_a.text

    detail_a = client.get(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=auth_headers)
    assert detail_a.status_code == 200
    assert detail_a.json()["last_breach_count"] == 3

    # Pause preserves breach history & clears next_check_at
    pause_resp = client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/pause", headers=auth_headers)
    assert pause_resp.status_code == 200
    paused = pause_resp.json()
    assert paused["is_enabled"] is False
    assert paused["status"] == "paused"
    assert paused["next_check_at"] is None
    assert paused["last_breach_count"] == 3

    # Resume sets is_enabled=True, status=pending, schedules next_check_at
    resume_resp = client.post(f"/api/v1/monitoring/subscriptions/{sub_id}/resume", headers=auth_headers)
    assert resume_resp.status_code == 200
    resumed = resume_resp.json()
    assert resumed["is_enabled"] is True
    assert resumed["status"] == "pending"
    assert resumed["next_check_at"] is not None

    # Delete removes subscription and writes safe audit event
    del_resp = client.delete(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=auth_headers)
    assert del_resp.status_code == 204
    assert client.get(f"/api/v1/monitoring/subscriptions/{sub_id}", headers=auth_headers).status_code == 404

    actions = {
        row.action
        for row in db_session.query(AuditLog).filter(AuditLog.resource == sub_id).all()
    }
    assert {
        "monitoring.subscription_created",
        "monitoring.subscription_paused",
        "monitoring.subscription_resumed",
        "monitoring.subscription_deleted",
    }.issubset(actions)


def test_create_subscription_rate_limited(client, auth_headers, monitoring_key):
    statuses = []
    for idx in range(11):
        resp = client.post(
            "/api/v1/monitoring/subscriptions",
            json={"email": f"ratelimit.{idx}@example.com", "consent_given": True},
            headers=auth_headers,
        )
        statuses.append(resp.status_code)
    assert 429 in statuses


def test_postgres_duplicate_subscription_concurrency(monitoring_key):
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.api.race.{uuid.uuid4().hex[:10]}@example.com"
    user_id = None

    try:
        with SessionLocal() as db:
            user = User(email=ephemeral_email, password_hash="not-a-real-hash", full_name="PG Race")
            db.add(user)
            db.commit()
            db.refresh(user)
            user_id = user.id

        barrier = threading.Barrier(4)
        outcomes: list[str] = []

        def worker(idx: int):
            email = "Concurrent.Citizen@Example.COM"
            encrypted_email, key_id = encrypt_monitored_email(email)
            email_hash = hash_monitored_email(email)
            with SessionLocal() as session:
                sub = MonitoringSubscription(
                    user_id=user_id,
                    email_hash=email_hash,
                    encrypted_email=encrypted_email,
                    encryption_key_id=key_id,
                    consent_given=True,
                    consent_at=sub_now(),
                    is_enabled=True,
                    status=MonitoringStatus.PENDING.value,
                    last_breach_fingerprints=[],
                )
                session.add(sub)
                barrier.wait(timeout=5)
                try:
                    session.commit()
                    outcomes.append("created")
                except IntegrityError:
                    session.rollback()
                    outcomes.append("conflict")

        from datetime import datetime, timezone

        def sub_now():
            return datetime.now(timezone.utc)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(4)))

        assert outcomes.count("created") == 1
        assert outcomes.count("conflict") == 3

        with SessionLocal() as verify_db:
            count = (
                verify_db.query(MonitoringSubscription)
                .filter(MonitoringSubscription.user_id == user_id)
                .count()
            )
            assert count == 1
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()
