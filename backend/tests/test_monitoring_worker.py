import logging
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import Base
from app.models.monitoring_subscription import (
    MonitoringSource,
    MonitoringStatus,
    MonitoringSubscription,
    compute_breach_fingerprint,
    encrypt_monitored_email,
    hash_monitored_email,
)
from app.models.user import User
from app.models.worker import ScheduledJob
from app.services.breach_provider import HibpBreachProvider
from app.services.monitoring_worker import (
    claim_due_monitoring_subscriptions,
    run_hibp_monitoring_batch,
)
from app.services.worker_jobs import ensure_scheduled_jobs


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
def hibp_worker_env(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    monkeypatch.setenv("HIBP_API_KEY", "test-hibp-api-key-secret")
    monkeypatch.setenv("HIBP_RATE_LIMIT_DELAY_SECONDS", "0")
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def _create_user(db_session, email: str = "hibp.owner@example.com") -> User:
    user = User(email=email, password_hash="not-a-real-hash", full_name="HIBP Test User")
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _create_sub(
    db_session,
    user_id: str,
    email: str,
    *,
    status: str = MonitoringStatus.PENDING.value,
    is_enabled: bool = True,
    next_check_at: datetime | None = None,
    last_successful_check_at: datetime | None = None,
    last_breach_count: int | None = None,
    last_breach_fingerprints: list[str] | None = None,
    pending_new_fingerprints: list[str] | None = None,
    retry_count: int = 0,
    processing_locked_until: datetime | None = None,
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
        is_enabled=is_enabled,
        status=status,
        next_check_at=next_check_at if next_check_at is not None else now - timedelta(minutes=1),
        last_successful_check_at=last_successful_check_at,
        last_breach_count=last_breach_count,
        last_breach_fingerprints=last_breach_fingerprints or [],
        pending_new_fingerprints=pending_new_fingerprints or [],
        retry_count=retry_count,
        processing_locked_until=processing_locked_until,
    )
    db_session.add(sub)
    db_session.commit()
    db_session.refresh(sub)
    return sub


def test_hibp_provider_http_outcomes():
    def _provider_with_handler(handler):
        transport = httpx.MockTransport(handler)
        client = httpx.Client(transport=transport)
        provider = HibpBreachProvider("secret-api-key-999")
        return provider, client

    # 200 OK
    p200, c200 = _provider_with_handler(
        lambda req: httpx.Response(
            200,
            json=[{"Name": "BreachAlpha", "BreachDate": "2024-01-01"}],
        )
    )
    out200 = p200.check_email_for_monitoring("a@example.com", http_client=c200)
    assert out200.outcome == "success"
    assert len(out200.breaches) == 1

    # 404 Clean
    p404, c404 = _provider_with_handler(lambda req: httpx.Response(404))
    out404 = p404.check_email_for_monitoring("a@example.com", http_client=c404)
    assert out404.outcome == "success"
    assert out404.breaches == []

    # 401/403 Auth Error
    p401, c401 = _provider_with_handler(lambda req: httpx.Response(401))
    out401 = p401.check_email_for_monitoring("a@example.com", http_client=c401)
    assert out401.outcome == "auth_error"
    assert out401.error_code == "hibp_auth_error"

    # 429 Rate Limit with Retry-After
    p429, c429 = _provider_with_handler(lambda req: httpx.Response(429, headers={"Retry-After": "120"}))
    out429 = p429.check_email_for_monitoring("a@example.com", http_client=c429)
    assert out429.outcome == "rate_limited"
    assert out429.retry_after_seconds == 120

    # 5xx Temporary Error
    p503, c503 = _provider_with_handler(lambda req: httpx.Response(503))
    out503 = p503.check_email_for_monitoring("a@example.com", http_client=c503)
    assert out503.outcome == "temporary_error"
    assert out503.error_code == "hibp_upstream_error"

    # Timeout
    def _timeout_handler(req):
        raise httpx.ReadTimeout("timed out")

    ptout, ctout = _provider_with_handler(_timeout_handler)
    out_tout = ptout.check_email_for_monitoring("a@example.com", http_client=ctout)
    assert out_tout.outcome == "temporary_error"
    assert out_tout.error_code == "hibp_timeout"


def test_missing_hibp_api_key_skips_without_marking_clean(db_session, monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    get_settings.cache_clear()
    try:
        user = _create_user(db_session)
        sub = _create_sub(db_session, user.id, "nokey@example.com")
        processed = run_hibp_monitoring_batch(db_session, worker_id="w-nokey")
        assert processed == 0

        db_session.refresh(sub)
        assert sub.status == "pending"
        assert sub.last_checked_at is None
        assert sub.last_successful_check_at is None
        assert sub.last_breach_count is None
    finally:
        get_settings.cache_clear()


def test_baseline_new_breach_unchanged_count_and_no_duplicates(db_session, hibp_worker_env, caplog):
    user = _create_user(db_session)
    sub = _create_sub(db_session, user.id, "Sensitive.Citizen@Example.COM")

    responses = [
        # 1st check: establishes baseline with 2 breaches (pending_new_fingerprints stays empty)
        [
            {"Name": "BreachOne", "BreachDate": "2024-01-01"},
            {"Name": "BreachTwo", "BreachDate": "2024-02-01"},
        ],
        # 2nd check: same 2 breaches -> no pending_new_fingerprints
        [
            {"Name": "BreachOne", "BreachDate": "2024-01-01"},
            {"Name": "BreachTwo", "BreachDate": "2024-02-01"},
        ],
        # 3rd check: total count STILL 2, but BreachTwo replaced by BreachThree -> detects BreachThree!
        [
            {"Name": "BreachOne", "BreachDate": "2024-01-01"},
            {"Name": "BreachThree", "BreachDate": "2025-03-01"},
        ],
        # 4th check: same as 3rd -> unconsumed pending_new_fingerprints preserved without duplicate
        [
            {"Name": "BreachOne", "BreachDate": "2024-01-01"},
            {"Name": "BreachThree", "BreachDate": "2025-03-01"},
        ],
    ]
    call_idx = {"i": 0}

    class _FakeProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            from app.services.breach_provider import HibpMonitoringOutcome

            idx = call_idx["i"]
            call_idx["i"] += 1
            return HibpMonitoringOutcome(outcome="success", breaches=responses[idx])

    provider = _FakeProvider()

    with caplog.at_level(logging.DEBUG):
        # 1st check (baseline)
        assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=provider) == 1
        db_session.refresh(sub)
        assert sub.status == "active"
        assert sub.last_breach_count == 2
        assert sub.pending_new_fingerprints == []
        assert sub.last_successful_check_at is not None

        # 2nd check (same breaches)
        sub.next_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db_session.commit()
        assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=provider) == 1
        db_session.refresh(sub)
        assert sub.pending_new_fingerprints == []

        # 3rd check (count unchanged at 2, new breach discovered)
        sub.next_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db_session.commit()
        assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=provider) == 1
        db_session.refresh(sub)
        expected_new = compute_breach_fingerprint("BreachThree", "2025-03-01")
        assert sub.last_breach_count == 2
        assert sub.pending_new_fingerprints == [expected_new]

        # 4th check (same breaches again -> no duplicate in pending_new_fingerprints)
        sub.next_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db_session.commit()
        assert run_hibp_monitoring_batch(db_session, worker_id="w1", provider=provider) == 1
        db_session.refresh(sub)
        assert sub.pending_new_fingerprints == [expected_new]

    # Plaintext email and API key must never appear in logs
    assert "sensitive.citizen@example.com" not in caplog.text.lower()
    assert "test-hibp-api-key-secret" not in caplog.text


def test_clean_404_and_provider_failures_preserve_baseline(db_session, hibp_worker_env):
    from app.services.breach_provider import HibpMonitoringOutcome

    user = _create_user(db_session)
    existing_fp = compute_breach_fingerprint("PriorBreach", "2023-01-01")
    prior_success = datetime.now(timezone.utc) - timedelta(days=1)

    sub_fail = _create_sub(
        db_session,
        user.id,
        "preserve@example.com",
        status=MonitoringStatus.ACTIVE.value,
        last_successful_check_at=prior_success,
        last_breach_count=1,
        last_breach_fingerprints=[existing_fp],
    )
    sub_clean = _create_sub(db_session, user.id, "clean404@example.com")

    class _MixedProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            if email == "preserve@example.com":
                return HibpMonitoringOutcome(outcome="temporary_error", error_code="hibp_upstream_error")
            return HibpMonitoringOutcome(outcome="success", breaches=[])

    # Partial failure in batch does not stop sub_clean from succeeding
    processed = run_hibp_monitoring_batch(db_session, worker_id="w-mix", provider=_MixedProvider())
    assert processed == 2

    db_session.refresh(sub_fail)
    assert sub_fail.status == "error"
    assert sub_fail.last_error_code == "hibp_upstream_error"
    assert sub_fail.retry_count == 1
    assert sub_fail.last_breach_count == 1
    assert sub_fail.last_breach_fingerprints == [existing_fp]

    db_session.refresh(sub_clean)
    assert sub_clean.status == "active"
    assert sub_clean.last_breach_count == 0
    assert sub_clean.last_breach_fingerprints == []
    assert sub_clean.last_successful_check_at is not None


def test_429_rate_limit_defers_remaining_batch_and_job(db_session, hibp_worker_env):
    from app.services.breach_provider import HibpMonitoringOutcome

    ensure_scheduled_jobs(db_session)
    user = _create_user(db_session)
    s1 = _create_sub(db_session, user.id, "first429@example.com")
    s2 = _create_sub(db_session, user.id, "second429@example.com")

    class _RateLimitProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(
                outcome="rate_limited",
                retry_after_seconds=90,
                error_code="hibp_rate_limited",
            )

    processed = run_hibp_monitoring_batch(db_session, worker_id="w-429", provider=_RateLimitProvider())
    assert processed == 1

    db_session.refresh(s1)
    db_session.refresh(s2)
    assert s1.status == "error"
    assert s1.last_error_code == "hibp_rate_limited"
    # Remaining subscription lock was released and deferred
    assert s2.processing_locked_by is None
    assert s2.processing_locked_until is None
    assert s2.next_check_at.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)

    job = db_session.get(ScheduledJob, "hibp_breach_monitoring")
    assert job.next_run_at.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)


def test_auth_error_401_marks_needs_attention_without_retry(db_session, hibp_worker_env):
    from app.services.breach_provider import HibpMonitoringOutcome

    user = _create_user(db_session)
    sub = _create_sub(db_session, user.id, "autherr@example.com")

    class _AuthFailProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(outcome="auth_error", error_code="hibp_auth_error")

    assert run_hibp_monitoring_batch(db_session, worker_id="w-auth", provider=_AuthFailProvider()) == 1
    db_session.refresh(sub)
    assert sub.status == "needs_attention"
    assert sub.last_error_code == "hibp_auth_error"
    assert sub.next_check_at is None


def test_paused_and_disabled_subscriptions_never_processed(db_session, hibp_worker_env):
    user = _create_user(db_session)
    paused = _create_sub(
        db_session,
        user.id,
        "paused@example.com",
        status=MonitoringStatus.PAUSED.value,
        is_enabled=False,
    )
    disabled = _create_sub(
        db_session,
        user.id,
        "disabled@example.com",
        status=MonitoringStatus.ACTIVE.value,
        is_enabled=False,
    )

    class _BoomProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            raise AssertionError("Should never be called for paused/disabled subscriptions")

    assert run_hibp_monitoring_batch(db_session, worker_id="w-skip", provider=_BoomProvider()) == 0
    db_session.refresh(paused)
    db_session.refresh(disabled)
    assert paused.last_checked_at is None
    assert disabled.last_checked_at is None


def test_expired_subscription_lease_recovers_after_crash(db_session, hibp_worker_env):
    from app.services.breach_provider import HibpMonitoringOutcome

    user = _create_user(db_session)
    sub = _create_sub(
        db_session,
        user.id,
        "crashed.lease@example.com",
        processing_locked_until=datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    class _OkProvider:
        def check_email_for_monitoring(self, email: str, **_kwargs):
            return HibpMonitoringOutcome(outcome="success", breaches=[])

    assert run_hibp_monitoring_batch(db_session, worker_id="w-recover", provider=_OkProvider()) == 1
    db_session.refresh(sub)
    assert sub.status == "active"
    assert sub.processing_locked_by is None
    assert sub.processing_locked_until is None


def test_postgres_skip_locked_multi_worker_subscription_claiming(hibp_worker_env):
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.hibp.race.{uuid.uuid4().hex[:10]}@example.com"
    user_id = None

    try:
        with SessionLocal() as db:
            user = _create_user(db, email=ephemeral_email)
            user_id = user.id
            sub = _create_sub(db, user_id, "pg.concurrent.target@example.com")
            target_sub_id = sub.id

        barrier = threading.Barrier(2)
        claimed_by: dict[str, list[str]] = {"w1": [], "w2": []}

        def claim_worker(wname: str):
            with SessionLocal() as session:
                barrier.wait(timeout=5)
                items = claim_due_monitoring_subscriptions(
                    session,
                    worker_id=wname,
                    batch_size=10,
                    lock_seconds=60,
                )
                claimed_by[wname] = [i.id for i in items if i.id == target_sub_id]

        t1 = threading.Thread(target=claim_worker, args=("w1",))
        t2 = threading.Thread(target=claim_worker, args=("w2",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        total_claims = len(claimed_by["w1"]) + len(claimed_by["w2"])
        assert total_claims == 1
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()


def test_alembic_monitoring_worker_fields_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_mon_worker.db"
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
            command.stamp(alembic_cfg, "e4a9c3b17f2d")

            command.downgrade(alembic_cfg, "d8f2a1c49e7b")
            cols_down = {c["name"] for c in inspect(engine).get_columns("monitoring_subscriptions")}
            assert "pending_new_fingerprints" not in cols_down
            assert "retry_count" not in cols_down
            assert "processing_locked_by" not in cols_down
            assert "processing_locked_until" not in cols_down

            command.upgrade(alembic_cfg, "head")
            cols_head = {c["name"] for c in inspect(engine).get_columns("monitoring_subscriptions")}
            assert {
                "pending_new_fingerprints",
                "retry_count",
                "processing_locked_by",
                "processing_locked_until",
            }.issubset(cols_head)
            engine.dispose()
    finally:
        get_settings.cache_clear()
