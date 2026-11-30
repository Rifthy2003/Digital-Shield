import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import Base
from app.models.alert import Alert, AlertCategory, AlertSeverity
from app.models.breach_check import BreachCheck
from app.models.monitoring_subscription import (
    MonitoringSource,
    MonitoringStatus,
    MonitoringSubscription,
    compute_breach_fingerprint,
    encrypt_monitored_email,
    hash_monitored_email,
)
from app.models.security_score import SecurityScore
from app.models.user import User
from app.services.breach_provider import HibpMonitoringOutcome
from app.services.monitoring_alerts import process_pending_breach_alerts
from app.services.monitoring_worker import run_hibp_monitoring_batch
from app.services.security_score import calculate_security_score


@contextmanager
def _preserve_logging_config():
    root_logger = logging.getLogger()
    saved_root_handlers = list(root_logger.handlers)
    saved_root_level = root_logger.level
    saved_loggers = {
        name: (logger.disabled, logger.level, logger.propagate, list(logger.handlers))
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


@pytest.fixture
def alert_worker_env(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    monkeypatch.setenv("HIBP_API_KEY", "test-hibp-key")
    monkeypatch.setenv("HIBP_RATE_LIMIT_DELAY_SECONDS", "0")
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def _create_user(db_session, email: str) -> User:
    user = User(email=email, password_hash="not-a-real-hash", full_name="Alert Flow User")
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _create_sub(
    db_session,
    user_id: str,
    email: str,
    *,
    status: str = MonitoringStatus.ACTIVE.value,
    last_successful_check_at: datetime | None = None,
    last_breach_count: int | None = None,
    last_breach_fingerprints: list[str] | None = None,
    pending_new_fingerprints: list[str] | None = None,
    acknowledged_breach_fingerprints: list[str] | None = None,
) -> MonitoringSubscription:
    enc, key_id = encrypt_monitored_email(email)
    now = datetime.now(timezone.utc)
    sub = MonitoringSubscription(
        user_id=user_id,
        email_hash=hash_monitored_email(email),
        encrypted_email=enc,
        encryption_key_id=key_id,
        source=MonitoringSource.MANUAL.value,
        consent_given=True,
        consent_at=now,
        is_enabled=True,
        status=status,
        next_check_at=now - timedelta(minutes=1),
        last_successful_check_at=last_successful_check_at,
        last_breach_count=last_breach_count,
        last_breach_fingerprints=last_breach_fingerprints or [],
        pending_new_fingerprints=pending_new_fingerprints or [],
        acknowledged_breach_fingerprints=acknowledged_breach_fingerprints or [],
    )
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)
    return sub


def test_baseline_produces_no_alert_and_new_breach_creates_safe_alert(db_session, alert_worker_env):
    user = _create_user(db_session, "baseline.alert@example.com")
    sub = _create_sub(db_session, user.id, "Rifthy.Citizen@Example.COM", status=MonitoringStatus.PENDING.value)

    # 1. Baseline check with 1 breach -> NO alert generated
    class _BaselineProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(
                outcome="success",
                breaches=[{"Name": "OldBreach", "BreachDate": "2022-01-01", "Description": "RAW_HIBP_DESC"}],
            )

    assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=_BaselineProvider()) == 1
    assert process_pending_breach_alerts(db_session) == 0
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 0

    # 2. Subsequent check discovers 2 new breaches -> 1 grouped alert created & fingerprints acknowledged
    sub.next_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db_session.commit()

    class _NewBreachProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(
                outcome="success",
                breaches=[
                    {"Name": "OldBreach", "BreachDate": "2022-01-01", "Description": "RAW_HIBP_DESC"},
                    {"Name": "NewBreachA", "BreachDate": "2025-01-01", "Description": "SECRET_DESC_A"},
                    {"Name": "NewBreachB", "BreachDate": "2025-02-01", "Description": "SECRET_DESC_B"},
                ],
            )

    assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=_NewBreachProvider()) == 1
    assert process_pending_breach_alerts(db_session) == 1

    db_session.refresh(sub)
    assert sub.pending_new_fingerprints == []
    assert len(sub.acknowledged_breach_fingerprints) == 2

    alerts = db_session.query(Alert).filter(
        Alert.user_id == user.id,
        Alert.category == AlertCategory.BREACH_EXPOSURE,
    ).all()
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity == AlertSeverity.HIGH
    assert alert.action_url == "/breach-checker"
    assert "2 newly discovered data breaches" in alert.message
    # Privacy: never expose plaintext email, email hash, or raw HIBP descriptions
    assert "rifthy.citizen@example.com" not in alert.message.lower()
    assert sub.email_hash not in alert.message
    assert "SECRET_DESC_A" not in str(alert.details)
    assert "SECRET_DESC_B" not in alert.message

    # 3. Repeated processing does not create duplicate alerts
    assert process_pending_breach_alerts(db_session) == 0
    assert db_session.query(Alert).filter(Alert.user_id == user.id, Alert.category == AlertCategory.BREACH_EXPOSURE).count() == 1


def test_failed_alert_creation_retains_pending_fingerprints_and_retry_recovers(db_session, alert_worker_env):
    user = _create_user(db_session, "retry.alert@example.com")
    fp = compute_breach_fingerprint("RetryBreach", "2025-04-01")
    sub = _create_sub(
        db_session,
        user.id,
        "retry.target@example.com",
        last_successful_check_at=datetime.now(timezone.utc),
        last_breach_count=1,
        last_breach_fingerprints=[fp],
        pending_new_fingerprints=[fp],
    )

    with patch("app.services.monitoring_alerts.create_or_update_alert", side_effect=RuntimeError("simulated DB failure")):
        with pytest.raises(RuntimeError):
            process_pending_breach_alerts(db_session)

    # Pending fingerprints must still be preserved and unacknowledged
    db_session.refresh(sub)
    assert sub.pending_new_fingerprints == [fp]
    assert sub.acknowledged_breach_fingerprints == []
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 0

    # Retry succeeds and acknowledges fingerprint
    assert process_pending_breach_alerts(db_session) == 1
    db_session.refresh(sub)
    assert sub.pending_new_fingerprints == []
    assert sub.acknowledged_breach_fingerprints == [fp]
    assert db_session.query(Alert).filter(Alert.user_id == user.id, Alert.category == AlertCategory.BREACH_EXPOSURE).count() == 1


def test_resolved_alert_lifecycle_and_cross_user_isolation(client, db_session, auth_headers, alert_worker_env):
    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    other_user = _create_user(db_session, "other.mon@example.com")

    fp1 = compute_breach_fingerprint("FirstIncident", "2025-01-01")
    fp2 = compute_breach_fingerprint("SecondIncident", "2025-05-01")

    sub_primary = _create_sub(
        db_session,
        primary_user.id,
        "primary.mon@example.com",
        last_successful_check_at=datetime.now(timezone.utc),
        last_breach_count=1,
        pending_new_fingerprints=[fp1],
    )
    sub_other = _create_sub(
        db_session,
        other_user.id,
        "other.target@example.com",
        last_successful_check_at=datetime.now(timezone.utc),
        last_breach_count=1,
        pending_new_fingerprints=[fp1],
    )

    assert process_pending_breach_alerts(db_session) == 2

    # Primary user only sees their own alert via API
    list_resp = client.get("/api/v1/alerts", headers=auth_headers)
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) == 1
    first_alert_id = items[0]["id"]
    assert items[0]["action_url"] == "/breach-checker"
    assert "primary.mon@example.com" not in items[0]["message"]
    assert sub_primary.email_hash not in str(items[0])

    # Resolve primary user's first alert
    res_resp = client.post(f"/api/v1/alerts/{first_alert_id}/resolve", headers=auth_headers)
    assert res_resp.status_code == 200
    assert res_resp.json()["is_resolved"] is True

    # A genuinely new breach fingerprint creates a second alert after the first was resolved
    sub_primary.pending_new_fingerprints = [fp2]
    sub_primary.last_breach_count = 2
    db_session.commit()

    assert process_pending_breach_alerts(db_session) == 1
    primary_alerts = (
        db_session.query(Alert)
        .filter(Alert.user_id == primary_user.id, Alert.category == AlertCategory.BREACH_EXPOSURE)
        .all()
    )
    assert len(primary_alerts) == 2
    assert db_session.query(Alert).filter(Alert.user_id == other_user.id).count() == 1


def test_security_score_deducted_once_without_double_counting(db_session, alert_worker_env):
    user = _create_user(db_session, "score.mon@example.com")
    # Clean monitoring check gives full 30/30 breach_exposure credit
    sub = _create_sub(
        db_session,
        user.id,
        "score.target@example.com",
        last_successful_check_at=datetime.now(timezone.utc),
        last_breach_count=0,
    )
    clean_score = calculate_security_score(db_session, user)
    assert clean_score.breakdown["breach_exposure"].points == 30

    # New breach detected -> score drops once (30 -> 0 on breach_exposure, triggering SCORE_DROP)
    fp1 = compute_breach_fingerprint("ScoreBreach1", "2025-01-01")
    sub.last_breach_count = 1
    sub.last_breach_fingerprints = [fp1]
    sub.pending_new_fingerprints = [fp1]
    db_session.commit()

    assert process_pending_breach_alerts(db_session) == 1
    exposed_score = calculate_security_score(db_session, user)
    assert exposed_score.breakdown["breach_exposure"].points == 0
    assert exposed_score.score == clean_score.score - 30

    # Adding a BreachCheck exposure or a second breach does NOT double-deduct below 0
    db_session.add(
        BreachCheck(
            user_id=user.id,
            email_hash=sub.email_hash,
            provider_configured=True,
            exposure_found=True,
            breach_count=2,
            details={},
        )
    )
    fp2 = compute_breach_fingerprint("ScoreBreach2", "2025-02-01")
    sub.last_breach_count = 2
    sub.pending_new_fingerprints = [fp2]
    db_session.commit()

    assert process_pending_breach_alerts(db_session) == 1
    second_score = calculate_security_score(db_session, user)
    assert second_score.score == exposed_score.score
    assert db_session.query(SecurityScore).filter(SecurityScore.user_id == user.id).count() == 1


def test_postgres_concurrent_alert_processors_do_not_duplicate_alerts(alert_worker_env):
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.alert.proc.{uuid.uuid4().hex[:10]}@example.com"
    user_id = None

    try:
        fp = compute_breach_fingerprint("ConcurrentAlertBreach", "2025-06-01")
        with SessionLocal() as db:
            user = _create_user(db, ephemeral_email)
            user_id = user.id
            sub = _create_sub(
                db,
                user_id,
                "pg.alert.target@example.com",
                last_successful_check_at=datetime.now(timezone.utc),
                last_breach_count=1,
                last_breach_fingerprints=[fp],
                pending_new_fingerprints=[fp],
            )
            sub_id = sub.id

        barrier = threading.Barrier(4)
        results: list[int] = []

        def worker(_idx: int):
            with SessionLocal() as session:
                barrier.wait(timeout=5)
                count = process_pending_breach_alerts(session)
                results.append(count)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(4)))

        with SessionLocal() as verify_db:
            alerts = (
                verify_db.query(Alert)
                .filter(Alert.user_id == user_id, Alert.category == AlertCategory.BREACH_EXPOSURE)
                .all()
            )
            assert len(alerts) == 1
            sub_row = verify_db.get(MonitoringSubscription, sub_id)
            assert sub_row.pending_new_fingerprints == []
            assert sub_row.acknowledged_breach_fingerprints == [fp]
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()


def test_alembic_acknowledged_fingerprints_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_ack_fp.db"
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
            command.stamp(alembic_cfg, "f1b4d8e29a3c")

            command.downgrade(alembic_cfg, "e4a9c3b17f2d")
            cols_down = {c["name"] for c in inspect(engine).get_columns("monitoring_subscriptions")}
            assert "acknowledged_breach_fingerprints" not in cols_down

            command.upgrade(alembic_cfg, "head")
            cols_head = {c["name"] for c in inspect(engine).get_columns("monitoring_subscriptions")}
            assert "acknowledged_breach_fingerprints" in cols_head
            engine.dispose()
    finally:
        get_settings.cache_clear()
