import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pyotp
import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import Base
from app.models.alert import Alert, AlertCategory, AlertSeverity
from app.models.security_score import SecurityScore
from app.models.user import User
from app.services.alert_service import (
    create_or_update_alert,
    sanitize_alert_details,
    validate_action_url,
)
from app.services.breach_provider import BreachResult
from app.services.security_score import (
    SCORE_DROP_ALERT_THRESHOLD,
    record_security_score_if_changed,
)
from app.services.url_analysis import UrlAnalysisResult


def _create_user(db_session, email: str = "alert.user@example.com") -> User:
    user = User(
        email=email,
        password_hash="not-a-real-hash",
        full_name="Alert User",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def test_create_or_update_alert_deduplicates_and_escalates(db_session):
    user = _create_user(db_session)

    alert1, created1 = create_or_update_alert(
        db_session,
        user_id=user.id,
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.HIGH_RISK_URL,
        title="Suspicious URL",
        message="First detection.",
        dedupe_key="high_risk_url:abc",
        action_url="/url-checker",
        details={"risk_score": 70},
    )
    db_session.commit()

    assert created1 is True
    first_seen = alert1.last_seen_at
    assert first_seen is not None
    assert alert1.action_url == "/url-checker"
    assert alert1.details == {"risk_score": 70}

    # Simulate time passing before second detection
    alert1.last_seen_at = first_seen - timedelta(minutes=5)
    db_session.commit()
    older_seen = alert1.last_seen_at

    # Second call with higher severity updates existing unresolved alert
    alert2, created2 = create_or_update_alert(
        db_session,
        user_id=user.id,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.HIGH_RISK_URL,
        title="High-risk URL",
        message="Second detection.",
        dedupe_key="high_risk_url:abc",
        action_url="/url-checker",
        details={"risk_score": 90},
    )
    db_session.commit()

    assert created2 is False
    assert alert2.id == alert1.id
    assert alert2.severity == AlertSeverity.HIGH
    assert alert2.message == "Second detection."
    assert alert2.last_seen_at > older_seen
    assert alert2.details == {"risk_score": 90}

    # Lower severity must not downgrade an active higher-severity alert
    alert3, created3 = create_or_update_alert(
        db_session,
        user_id=user.id,
        severity=AlertSeverity.INFO,
        category=AlertCategory.HIGH_RISK_URL,
        title="Info URL",
        message="Third detection.",
        dedupe_key="high_risk_url:abc",
    )
    db_session.commit()

    assert created3 is False
    assert alert3.id == alert1.id
    assert alert3.severity == AlertSeverity.HIGH
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 1


def test_new_alert_allowed_after_resolving_previous(db_session):
    user = _create_user(db_session)

    first, created1 = create_or_update_alert(
        db_session,
        user_id=user.id,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.BREACH_EXPOSURE,
        title="Breach exposure",
        message="Found in breach.",
        dedupe_key="breach_exposure:hash1",
        action_url="/breach-checker",
    )
    first.is_resolved = True
    first.resolved_at = datetime.utcnow()
    db_session.commit()

    second, created2 = create_or_update_alert(
        db_session,
        user_id=user.id,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.BREACH_EXPOSURE,
        title="Breach exposure",
        message="Found in new breach.",
        dedupe_key="breach_exposure:hash1",
        action_url="/breach-checker",
    )
    db_session.commit()

    assert created1 is True
    assert created2 is True
    assert second.id != first.id
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 2


def test_concurrent_create_or_update_alert_deduplicates(tmp_path):
    db_file = tmp_path / "concurrent_alerts.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with SessionLocal() as setup_db:
        user = _create_user(setup_db, email="race@example.com")
        user_id = user.id

    def worker(idx: int) -> bool:
        with SessionLocal() as session:
            _, created = create_or_update_alert(
                session,
                user_id=user_id,
                severity=AlertSeverity.HIGH,
                category=AlertCategory.HIGH_RISK_URL,
                title="Concurrent URL alert",
                message=f"Detection #{idx}",
                dedupe_key="high_risk_url:concurrent",
                action_url="/url-checker",
            )
            session.commit()
            return created

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(worker, range(6)))

    with SessionLocal() as verify_db:
        rows = verify_db.query(Alert).filter(
            Alert.user_id == user_id,
            Alert.dedupe_key == "high_risk_url:concurrent",
            Alert.is_resolved.is_(False),
        ).all()
        assert len(rows) == 1
        assert any(results)

    engine.dispose()


def test_validate_action_url_rejects_unsafe_routes():
    assert validate_action_url(None) is None
    assert validate_action_url("") is None
    assert validate_action_url("/breach-checker") == "/breach-checker"
    assert validate_action_url("/url-checker?tab=recent") == "/url-checker?tab=recent"
    assert validate_action_url("/profile") == "/profile"

    for bad in (
        "https://evil.com/phish",
        "//evil.com/phish",
        "javascript:alert(1)",
        "/admin/delete-all",
    ):
        with pytest.raises(ValueError):
            validate_action_url(bad)


def test_sanitize_alert_details_strips_secrets_and_pii():
    cleaned = sanitize_alert_details(
        {
            "risk_score": 85,
            "breach_count": 3,
            "email": "victim@example.com",
            "access_token": "secret-token-value",
            "password": "my-password",
            "raw_text": "sensitive message body",
            "note": "Contact victim@example.com immediately",
            "nested": {
                "token": "nested-secret",
                "safe_flag": True,
            },
        }
    )

    assert cleaned["risk_score"] == 85
    assert cleaned["breach_count"] == 3
    assert "email" not in cleaned
    assert "access_token" not in cleaned
    assert "password" not in cleaned
    assert "raw_text" not in cleaned
    assert "victim@example.com" not in str(cleaned)
    assert cleaned["nested"] == {"safe_flag": True}


def test_alert_ownership_and_resolve_sets_resolved_at(client, db_session, auth_headers):
    other_user = _create_user(db_session, email="other.owner@example.com")
    other_alert, _ = create_or_update_alert(
        db_session,
        user_id=other_user.id,
        severity=AlertSeverity.MEDIUM,
        category=AlertCategory.ACCOUNT,
        title="Other user's alert",
        message="Belongs to another user.",
        dedupe_key="other:alert",
    )
    db_session.commit()

    # Primary user cannot read or resolve another user's alert
    assert client.post(f"/api/v1/alerts/{other_alert.id}/read", headers=auth_headers).status_code == 404
    assert client.post(f"/api/v1/alerts/{other_alert.id}/resolve", headers=auth_headers).status_code == 404

    # Create an alert for the authenticated primary user
    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    own_alert, _ = create_or_update_alert(
        db_session,
        user_id=primary_user.id,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.ACCOUNT,
        title="Own alert",
        message="Belongs to primary user.",
        dedupe_key="own:alert",
        action_url="/profile",
    )
    db_session.commit()

    resolve_resp = client.post(f"/api/v1/alerts/{own_alert.id}/resolve", headers=auth_headers)
    assert resolve_resp.status_code == 200
    body = resolve_resp.json()
    assert body["is_resolved"] is True
    assert body["resolved_at"] is not None
    assert body["action_url"] == "/profile"


def test_url_and_message_checkers_deduplicate_high_risk_alerts(client, db_session, auth_headers):
    user = db_session.query(User).filter(User.email == "test.user@example.com").one()

    # URL checker called twice with same high-risk URL
    bad_url = "http://phish.example/login/verify"
    fake_url_result = UrlAnalysisResult(
        url=bad_url,
        domain="phish.example",
        risk_score=85,
        risk_level="high",
        indicators=[{"key": "blocklisted_domain", "triggered": True, "weight": 25}],
    )
    with patch("app.api.routes.url_checker.analyze_url", return_value=fake_url_result):
        for _ in range(2):
            resp = client.post("/api/v1/url-checker/check", json={"url": bad_url}, headers=auth_headers)
            assert resp.status_code == 200
            assert resp.json()["risk_level"] == "high"

    url_alerts = db_session.query(Alert).filter(
        Alert.user_id == user.id,
        Alert.category == AlertCategory.HIGH_RISK_URL,
    ).all()
    assert len(url_alerts) == 1
    assert url_alerts[0].action_url == "/url-checker"

    # Message checker called twice with same high-risk message
    phishing_msg = "URGENT: Your bank account will be suspended. Verify your password and OTP now: http://bit.ly/xyz"
    for _ in range(2):
        resp = client.post("/api/v1/message-checker/check", json={"content": phishing_msg}, headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["risk_level"] == "high"

    msg_alerts = db_session.query(Alert).filter(
        Alert.user_id == user.id,
        Alert.category == AlertCategory.HIGH_RISK_MESSAGE,
    ).all()
    assert len(msg_alerts) == 1
    assert msg_alerts[0].action_url == "/message-checker"
    assert "URGENT" not in str(msg_alerts[0].details)


def test_breach_checker_deduplicates_without_exposing_email(client, db_session, auth_headers):
    user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    fake_result = BreachResult(
        configured=True,
        exposure_found=True,
        breach_count=2,
        breach_names=["ExampleBreach", "OtherBreach"],
        message="Email appeared in 2 known data breaches.",
    )

    class _FakeProvider:
        async def check_email(self, email: str) -> BreachResult:
            return fake_result

    with patch("app.api.routes.security_checks.get_breach_provider", return_value=_FakeProvider()):
        for _ in range(2):
            resp = client.post(
                "/api/v1/breach-checker/check",
                json={"email": "sensitive.citizen@example.com"},
                headers=auth_headers,
            )
            assert resp.status_code == 200

    breach_alerts = db_session.query(Alert).filter(
        Alert.user_id == user.id,
        Alert.category == AlertCategory.BREACH_EXPOSURE,
    ).all()
    assert len(breach_alerts) == 1
    assert breach_alerts[0].action_url == "/breach-checker"
    assert "sensitive.citizen@example.com" not in breach_alerts[0].title
    assert "sensitive.citizen@example.com" not in breach_alerts[0].message
    assert "sensitive.citizen@example.com" not in str(breach_alerts[0].details)


def test_dashboard_does_not_duplicate_score_snapshots_and_mfa_drop_alerts(client, db_session, auth_headers, monkeypatch):
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    try:
        user = db_session.query(User).filter(User.email == "test.user@example.com").one()

        # Repeated dashboard calls must only create one SecurityScore snapshot when score is unchanged
        for _ in range(3):
            resp = client.get("/api/v1/dashboard", headers=auth_headers)
            assert resp.status_code == 200

        snapshots = db_session.query(SecurityScore).filter(SecurityScore.user_id == user.id).all()
        assert len(snapshots) == 1
        baseline_score = snapshots[0].score

        # Enroll and verify MFA (+30 points) -> new snapshot, no score-drop alert
        enroll_resp = client.post("/api/v1/auth/mfa/enroll/start", headers=auth_headers)
        assert enroll_resp.status_code == 200
        secret = enroll_resp.json()["secret"]
        code = pyotp.TOTP(secret).now()
        verify_resp = client.post("/api/v1/auth/mfa/enroll/verify", json={"code": code}, headers=auth_headers)
        assert verify_resp.status_code == 200

        snapshots_after_enable = db_session.query(SecurityScore).filter(SecurityScore.user_id == user.id).order_by(SecurityScore.calculated_at.asc()).all()
        assert len(snapshots_after_enable) == 2
        assert snapshots_after_enable[-1].score >= baseline_score + SCORE_DROP_ALERT_THRESHOLD

        # Disable MFA (-30 points) -> new snapshot and SCORE_DROP alert
        recovery_code = verify_resp.json()["recovery_codes"][0]
        disable_resp = client.post(
            "/api/v1/auth/mfa/disable",
            json={"current_password": "CorrectHorse123Battery", "code": recovery_code},
            headers=auth_headers,
        )
        assert disable_resp.status_code == 200

        snapshots_after_disable = db_session.query(SecurityScore).filter(SecurityScore.user_id == user.id).all()
        assert len(snapshots_after_disable) == 3

        drop_alerts = db_session.query(Alert).filter(
            Alert.user_id == user.id,
            Alert.category == AlertCategory.SCORE_DROP,
        ).all()
        assert len(drop_alerts) == 1
        assert drop_alerts[0].action_url == "/dashboard"
        assert drop_alerts[0].details.get("drop") >= SCORE_DROP_ALERT_THRESHOLD
    finally:
        get_settings.cache_clear()


def test_record_security_score_if_changed_helper_skips_unchanged(db_session):
    user = _create_user(db_session, email="score.helper@example.com")
    first = record_security_score_if_changed(db_session, user, trigger="initial")
    db_session.commit()
    second = record_security_score_if_changed(db_session, user, trigger="refresh")
    db_session.commit()

    assert first.score == second.score
    assert db_session.query(SecurityScore).filter(SecurityScore.user_id == user.id).count() == 1


@contextmanager
def _preserve_logging_config():
    """
    Alembic's env.py calls logging.config.fileConfig(..., disable_existing_loggers=True),
    which disables pre-existing application loggers (such as app.config) for later tests.
    Snapshot and restore logger state so migration tests do not leak into other tests.
    """
    root_logger = logging.getLogger()
    saved_root_handlers = list(root_logger.handlers)
    saved_root_level = root_logger.level
    saved_loggers = {
        name: (
            logger.disabled,
            logger.level,
            logger.propagate,
            list(logger.handlers),
        )
        for name, logger in logging.root.manager.loggerDict.items()
        if isinstance(logger, logging.Logger)
    }
    try:
        yield
    finally:
        root_logger.handlers[:] = saved_root_handlers
        root_logger.setLevel(saved_root_level)
        for name, logger in list(logging.root.manager.loggerDict.items()):
            if isinstance(logger, logging.Logger):
                if name in saved_loggers:
                    disabled, level, propagate, handlers = saved_loggers[name]
                    logger.disabled = disabled
                    logger.setLevel(level)
                    logger.propagate = propagate
                    logger.handlers[:] = handlers
                else:
                    logger.disabled = False


def test_alembic_alert_migration_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_alerts.db"
    db_url = f"sqlite:///{db_file}"
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    try:
        with _preserve_logging_config():
            engine = create_engine(db_url)
            Base.metadata.create_all(bind=engine)
            command.stamp(alembic_cfg, "a4c9e1b23d5f")

            command.downgrade(alembic_cfg, "f3b7d2a84c1e")

            cols_down = {col["name"] for col in inspect(engine).get_columns("alerts")}
            idx_down = {idx["name"] for idx in inspect(engine).get_indexes("alerts")}
            assert "dedupe_key" not in cols_down
            assert "action_url" not in cols_down
            assert "details" not in cols_down
            assert "last_seen_at" not in cols_down
            assert "resolved_at" not in cols_down
            assert "uq_alerts_active_dedupe" not in idx_down

            command.upgrade(alembic_cfg, "head")

            cols_head = {col["name"] for col in inspect(engine).get_columns("alerts")}
            idx_head = {idx["name"] for idx in inspect(engine).get_indexes("alerts")}
            assert {"dedupe_key", "action_url", "details", "last_seen_at", "resolved_at"}.issubset(cols_head)
            assert "ix_alerts_user_resolved_created" in idx_head
            assert "uq_alerts_active_dedupe" in idx_head
            engine.dispose()
    finally:
        get_settings.cache_clear()


def test_postgres_partial_unique_index_and_concurrency():
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.alert.test.{uuid.uuid4()}@example.com"
    user_id = None

    try:
        # Verify PostgreSQL partial unique index definition exists on alerts
        with engine.connect() as conn:
            index_def = conn.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE tablename = 'alerts' AND indexname = 'uq_alerts_active_dedupe'"
                )
            ).scalar_one_or_none()
            assert index_def is not None
            assert "UNIQUE INDEX" in index_def.upper()
            assert "WHERE" in index_def.upper()

        with SessionLocal() as setup_db:
            user = _create_user(setup_db, email=ephemeral_email)
            user_id = user.id

        def worker(idx: int) -> bool:
            with SessionLocal() as session:
                _, created = create_or_update_alert(
                    session,
                    user_id=user_id,
                    severity=AlertSeverity.HIGH,
                    category=AlertCategory.HIGH_RISK_URL,
                    title="PostgreSQL Concurrent Alert",
                    message=f"PG detection #{idx}",
                    dedupe_key="pg_concurrent:key",
                    action_url="/url-checker",
                )
                session.commit()
                return created

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(worker, range(6)))

        with SessionLocal() as verify_db:
            active_rows = (
                verify_db.query(Alert)
                .filter(
                    Alert.user_id == user_id,
                    Alert.dedupe_key == "pg_concurrent:key",
                    Alert.is_resolved.is_(False),
                )
                .all()
            )
            assert len(active_rows) == 1
            assert any(results)

            # Resolve the active alert and verify a new alert is permitted with the same dedupe_key
            active_rows[0].is_resolved = True
            active_rows[0].resolved_at = datetime.utcnow()
            verify_db.commit()

            second_alert, created_second = create_or_update_alert(
                verify_db,
                user_id=user_id,
                severity=AlertSeverity.HIGH,
                category=AlertCategory.HIGH_RISK_URL,
                title="PostgreSQL Post-Resolve Alert",
                message="Recreated after resolve",
                dedupe_key="pg_concurrent:key",
                action_url="/url-checker",
            )
            verify_db.commit()
            assert created_second is True
            assert second_alert.id != active_rows[0].id
            assert (
                verify_db.query(Alert)
                .filter(Alert.user_id == user_id, Alert.dedupe_key == "pg_concurrent:key")
                .count()
                == 2
            )
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()
