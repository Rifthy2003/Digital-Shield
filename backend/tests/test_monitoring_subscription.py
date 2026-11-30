import logging
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.core.crypto import get_token_cipher
from app.database import Base
from app.models.monitoring_subscription import (
    MonitoringSource,
    MonitoringStatus,
    MonitoringSubscription,
    compute_breach_fingerprint,
    compute_breach_fingerprints,
    decrypt_monitored_email,
    encrypt_monitored_email,
    hash_monitored_email,
)
from app.models.user import User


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
def token_cipher_key(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def _create_user(db_session, email: str) -> User:
    user = User(
        email=email,
        password_hash="not-a-real-hash",
        full_name="Monitoring Test User",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _build_subscription(
    user_id: str,
    email: str,
    *,
    status: str = MonitoringStatus.ACTIVE.value,
    is_enabled: bool = True,
    consent_given: bool = True,
    consent_at: datetime | None = None,
    fingerprints: list[str] | None = None,
) -> MonitoringSubscription:
    encrypted_email, key_id = encrypt_monitored_email(email)
    return MonitoringSubscription(
        user_id=user_id,
        email_hash=hash_monitored_email(email),
        encrypted_email=encrypted_email,
        encryption_key_id=key_id,
        source=MonitoringSource.MANUAL.value,
        consent_given=consent_given,
        consent_at=consent_at if consent_at is not None else datetime.now(timezone.utc),
        is_enabled=is_enabled,
        status=status,
        last_breach_fingerprints=fingerprints or [],
    )


def test_subscription_creation_and_email_encryption_decryption(db_session, token_cipher_key):
    user = _create_user(db_session, "owner.one@example.com")
    sub = _build_subscription(user.id, "Monitored.Person@Example.COM")
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)

    assert sub.id is not None
    assert sub.user_id == user.id
    assert sub.source == "manual"
    assert sub.status == "active"
    assert sub.is_enabled is True
    assert sub.consent_given is True
    assert sub.consent_at is not None

    # Plaintext email must never appear in encrypted_email or email_hash
    assert "monitored.person" not in sub.encrypted_email.lower()
    assert "example.com" not in sub.encrypted_email.lower()
    assert len(sub.email_hash) == 64

    # Decrypts back to normalized email via TokenCipher
    cipher = get_token_cipher()
    assert decrypt_monitored_email(sub.encrypted_email, cipher=cipher) == "monitored.person@example.com"
    assert sub.encryption_key_id == cipher.key_id


def test_email_hash_normalization():
    h1 = hash_monitored_email("citizen.alpha@example.com")
    h2 = hash_monitored_email("  CITIZEN.Alpha@Example.COM  ")
    h3 = hash_monitored_email("citizen.beta@example.com")
    assert h1 == h2
    assert len(h1) == 64
    assert h1 != h3


def test_duplicate_active_subscription_prevented(db_session, token_cipher_key):
    user = _create_user(db_session, "dup.owner@example.com")
    sub1 = _build_subscription(user.id, "target@example.com", status=MonitoringStatus.ACTIVE.value)
    db_session.add(sub1)
    db_session.commit()

    sub2 = _build_subscription(user.id, "  TARGET@Example.com ", status=MonitoringStatus.PENDING.value)
    db_session.add(sub2)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_paused_subscription_allows_new_active_subscription(db_session, token_cipher_key):
    user = _create_user(db_session, "pause.owner@example.com")
    paused = _build_subscription(
        user.id,
        "paused.target@example.com",
        status=MonitoringStatus.PAUSED.value,
        is_enabled=False,
    )
    db_session.add(paused)
    db_session.commit()

    # Creating a new active subscription for the same user+email must succeed
    active = _build_subscription(
        user.id,
        "paused.target@example.com",
        status=MonitoringStatus.ACTIVE.value,
        is_enabled=True,
    )
    db_session.add(active)
    db_session.commit()

    assert db_session.query(MonitoringSubscription).filter(MonitoringSubscription.user_id == user.id).count() == 2


def test_consent_validation_enforced_by_database(db_session, token_cipher_key):
    user = _create_user(db_session, "consent.owner@example.com")

    no_consent = _build_subscription(user.id, "noconsent@example.com", consent_given=False)
    db_session.add(no_consent)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    encrypted_email, key_id = encrypt_monitored_email("notimestamp@example.com")
    no_timestamp = MonitoringSubscription(
        user_id=user.id,
        email_hash=hash_monitored_email("notimestamp@example.com"),
        encrypted_email=encrypted_email,
        encryption_key_id=key_id,
        consent_given=True,
        consent_at=None,
        is_enabled=True,
        status=MonitoringStatus.ACTIVE.value,
    )
    db_session.add(no_timestamp)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_user_ownership_isolation_and_cascade_delete(db_session, token_cipher_key):
    user_a = _create_user(db_session, "user.a@example.com")
    user_b = _create_user(db_session, "user.b@example.com")

    # Two distinct users can independently monitor the same normalized email
    sub_a = _build_subscription(user_a.id, "shared.alias@example.com")
    sub_b = _build_subscription(user_b.id, "shared.alias@example.com")
    db_session.add_all([sub_a, sub_b])
    db_session.commit()

    user_a_subs = db_session.query(MonitoringSubscription).filter(MonitoringSubscription.user_id == user_a.id).all()
    assert len(user_a_subs) == 1
    assert user_a_subs[0].id == sub_a.id

    # Deleting user_a cascades only to user_a's subscription
    db_session.delete(user_a)
    db_session.commit()
    remaining = db_session.query(MonitoringSubscription).all()
    assert len(remaining) == 1
    assert remaining[0].id == sub_b.id


def test_invalid_status_rejected_by_database(db_session, token_cipher_key):
    user = _create_user(db_session, "status.owner@example.com")
    invalid = _build_subscription(user.id, "status@example.com", status="invalid_status")
    db_session.add(invalid)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_breach_fingerprint_storage_and_change_detection(db_session, token_cipher_key):
    user = _create_user(db_session, "fp.owner@example.com")
    initial_breaches = [
        {"Name": "ExampleBreachOne", "BreachDate": "2024-01-15", "Description": "Sensitive HIBP text"},
        {"Name": "ExampleBreachTwo", "BreachDate": "2024-06-01", "Description": "More text"},
    ]
    fps = compute_breach_fingerprints(initial_breaches)
    assert len(fps) == 2
    assert all(len(fp) == 64 for fp in fps)
    assert "ExampleBreachOne" not in str(fps)
    assert "Sensitive HIBP text" not in str(fps)

    sub = _build_subscription(user.id, "fp.target@example.com", fingerprints=fps)
    sub.last_breach_count = len(fps)
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)

    assert sub.last_breach_fingerprints == fps

    # Even if breach_count remains 2, a new breach fingerprint is detected via set diff
    updated_breaches = [
        {"Name": "ExampleBreachOne", "BreachDate": "2024-01-15"},
        {"Name": "ExampleBreachThree", "BreachDate": "2025-02-01"},
    ]
    new_fps = set(compute_breach_fingerprints(updated_breaches))
    newly_discovered = new_fps - set(sub.last_breach_fingerprints)
    assert newly_discovered == {compute_breach_fingerprint("ExampleBreachThree", "2025-02-01")}


def test_alembic_monitoring_migration_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_monitoring.db"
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
            command.stamp(alembic_cfg, "d8f2a1c49e7b")

            command.downgrade(alembic_cfg, "c1e7f4a92b0d")
            assert "monitoring_subscriptions" not in set(inspect(engine).get_table_names())

            command.upgrade(alembic_cfg, "head")
            tables_head = set(inspect(engine).get_table_names())
            assert "monitoring_subscriptions" in tables_head
            idx_head = {idx["name"] for idx in inspect(engine).get_indexes("monitoring_subscriptions")}
            assert "uq_monitoring_subscriptions_active_user_email" in idx_head
            assert "ix_monitoring_subscriptions_enabled_next_check" in idx_head
            engine.dispose()
    finally:
        get_settings.cache_clear()


def test_postgres_monitoring_constraints_and_partial_unique_index(token_cipher_key):
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.mon.{uuid.uuid4().hex[:10]}@example.com"
    user_id = None

    try:
        # Verify PostgreSQL partial unique index definition in pg_indexes
        with engine.connect() as conn:
            index_def = conn.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE tablename = 'monitoring_subscriptions' "
                    "AND indexname = 'uq_monitoring_subscriptions_active_user_email'"
                )
            ).scalar_one_or_none()
            assert index_def is not None
            assert "UNIQUE INDEX" in index_def.upper()
            assert "WHERE" in index_def.upper()

        with SessionLocal() as db:
            user = _create_user(db, ephemeral_email)
            user_id = user.id

            # Active subscription succeeds
            s1 = _build_subscription(user_id, "pg.target@example.com", status=MonitoringStatus.ACTIVE.value)
            db.add(s1)
            db.commit()

            # Duplicate active subscription fails
            s2 = _build_subscription(user_id, "PG.Target@Example.com", status=MonitoringStatus.ACTIVE.value)
            db.add(s2)
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # Paused subscription succeeds even while active exists, and vice versa
            s_paused = _build_subscription(
                user_id,
                "pg.target@example.com",
                status=MonitoringStatus.PAUSED.value,
                is_enabled=False,
            )
            db.add(s_paused)
            db.commit()

            # Invalid consent fails
            s_bad_consent = _build_subscription(user_id, "pg.bad@example.com", consent_given=False)
            db.add(s_bad_consent)
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()
