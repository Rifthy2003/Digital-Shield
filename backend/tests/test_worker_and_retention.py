import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.models.alert import Alert, AlertCategory, AlertSeverity
from app.models.audit_log import AuditLog
from app.models.incident_report import IncidentCategory, IncidentReport, IncidentStatus
from app.models.message_check import MessageCheck
from app.models.oauth import ConnectedAccount, OAuthState, OAuthToken
from app.models.url_check import UrlCheck
from app.models.user import User, UserRole
from app.models.worker import JobExecution, ScheduledJob, WorkerHeartbeat
from app.services.retention import (
    cleanup_expired_oauth_states,
    cleanup_job_execution_history,
    cleanup_message_checks,
    cleanup_url_checks,
)
from app.services.worker_jobs import (
    abort_job_on_shutdown,
    claim_next_due_job,
    complete_job_failure,
    complete_job_success,
    ensure_scheduled_jobs,
    is_worker_healthy,
    sanitize_error_message,
    upsert_worker_heartbeat,
)
from app.worker import run_next_due_job, run_worker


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


def _make_user(db_session, *, email: str = "worker.user@example.com", role: UserRole = UserRole.CITIZEN) -> User:
    user = User(
        email=email,
        password_hash="not-a-real-hash",
        full_name="Worker Test User",
        role=role,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def test_ensure_scheduled_jobs_is_idempotent(db_session):
    ensure_scheduled_jobs(db_session)
    ensure_scheduled_jobs(db_session)

    jobs = db_session.query(ScheduledJob).order_by(ScheduledJob.job_key.asc()).all()
    keys = [j.job_key for j in jobs]
    assert keys == [
        "connected_account_health",
        "hibp_breach_alert_processing",
        "hibp_breach_monitoring",
        "job_history_retention",
        "message_check_retention",
        "oauth_state_cleanup",
        "url_check_retention",
    ]
    assert all(j.status == "idle" for j in jobs)


def test_sanitize_error_message_redacts_secrets_emails_and_urls():
    raw = (
        "Failed calling https://api.example.com/callback?code=secret123 for "
        "citizen@example.com with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc "
        "and password=MySecretPassword!"
    )
    cleaned = sanitize_error_message(raw)
    assert cleaned is not None
    assert "secret123" not in cleaned
    assert "citizen@example.com" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "MySecretPassword!" not in cleaned
    assert "[redacted-url]" in cleaned
    assert "[redacted-email]" in cleaned


def test_retry_backoff_and_terminal_failure(db_session):
    ensure_scheduled_jobs(db_session)
    now = datetime.utcnow()
    claimed = claim_next_due_job(db_session, worker_id="w1", lease_seconds=60, now=now)
    assert claimed is not None
    job_key, exec_id = claimed

    # Defer other jobs so retries deterministically target `job_key`
    for other in db_session.query(ScheduledJob).filter(ScheduledJob.job_key != job_key).all():
        other.next_run_at = now + timedelta(hours=24)
    db_session.commit()

    # Attempt 1 fails -> backoff retry (attempt_count=1 < max_attempts=3)
    complete_job_failure(
        db_session,
        job_key=job_key,
        execution_id=exec_id,
        error=RuntimeError("transient error for user@example.com token=abc123"),
        now=now,
    )
    job = db_session.get(ScheduledJob, job_key)
    assert job.status == "idle"
    assert job.attempt_count == 1
    assert job.next_run_at > now
    assert "user@example.com" not in (job.last_error or "")
    assert "abc123" not in (job.last_error or "")

    # Attempt 2 fails -> longer backoff
    t2 = job.next_run_at + timedelta(seconds=1)
    _, exec2 = claim_next_due_job(db_session, worker_id="w1", lease_seconds=60, now=t2)
    complete_job_failure(db_session, job_key=job_key, execution_id=exec2, error="second failure", now=t2)
    db_session.refresh(job)
    assert job.status == "idle"
    assert job.attempt_count == 2
    assert job.next_run_at > t2

    # Attempt 3 fails -> terminal failure (status="failed", next_run_at=None)
    t3 = job.next_run_at + timedelta(seconds=1)
    _, exec3 = claim_next_due_job(db_session, worker_id="w1", lease_seconds=60, now=t3)
    complete_job_failure(db_session, job_key=job_key, execution_id=exec3, error="terminal failure", now=t3)
    db_session.refresh(job)
    assert job.status == "failed"
    assert job.attempt_count == 3
    assert job.next_run_at is None


def test_stale_lease_recovery(db_session):
    t0 = datetime.utcnow() - timedelta(minutes=10)
    ensure_scheduled_jobs(db_session, now=t0)
    claimed = claim_next_due_job(db_session, worker_id="crashed-worker", lease_seconds=30, now=t0)
    assert claimed is not None
    job_key, old_exec_id = claimed

    # Ensure only the target job is due now
    for other in db_session.query(ScheduledJob).filter(ScheduledJob.job_key != job_key).all():
        other.next_run_at = datetime.utcnow() + timedelta(hours=1)
    db_session.commit()

    # Now lease has expired; healthy worker should recover it
    recovered = claim_next_due_job(db_session, worker_id="healthy-worker", lease_seconds=60, now=datetime.utcnow())
    assert recovered is not None
    rec_key, new_exec_id = recovered
    assert rec_key == job_key
    assert new_exec_id != old_exec_id

    old_exec = db_session.get(JobExecution, old_exec_id)
    assert old_exec.status == "failed"
    assert "Stale worker lease expired" in (old_exec.error_message or "")


def test_graceful_shutdown_aborts_unfinished_job_and_marks_heartbeat_stopped(db_session):
    ensure_scheduled_jobs(db_session)
    now = datetime.utcnow()
    claimed = claim_next_due_job(db_session, worker_id="w-shut", lease_seconds=60, now=now)
    assert claimed is not None
    job_key, exec_id = claimed

    abort_job_on_shutdown(db_session, job_key=job_key, execution_id=exec_id, now=now)
    job = db_session.get(ScheduledJob, job_key)
    execution = db_session.get(JobExecution, exec_id)
    assert job.status == "idle"
    assert job.locked_by is None
    assert job.last_success_at is None
    assert execution.status == "aborted"
    assert execution.finished_at is not None


def test_run_worker_heartbeat_while_idle_and_graceful_stop(tmp_path):
    db_file = tmp_path / "worker_loop.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    from app.database import Base

    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    stop_event = threading.Event()
    t = threading.Thread(
        target=run_worker,
        kwargs={
            "session_factory": SessionLocal,
            "stop_event": stop_event,
            "install_signal_handlers": False,
        },
        daemon=True,
    )
    t.start()

    # Wait briefly for worker startup & heartbeat
    deadline = time.time() + 5
    healthy = False
    while time.time() < deadline:
        with SessionLocal() as db:
            if is_worker_healthy(db):
                healthy = True
                break
        time.sleep(0.1)
    assert healthy is True

    stop_event.set()
    t.join(timeout=5)
    assert not t.is_alive()

    with SessionLocal() as db:
        hb = db.query(WorkerHeartbeat).first()
        assert hb is not None
        assert hb.status == "stopped"
        assert is_worker_healthy(db) is False
    engine.dispose()


def test_retention_jobs_preserve_active_oauth_alerts_audits_and_incidents(db_session):
    user = _make_user(db_session)
    now = datetime.utcnow()

    # 1. OAuthState: expired past grace, long-used, and active unconsumed
    expired_state = OAuthState(
        user_id=user.id,
        provider="google",
        platform="web",
        state_hash="h_exp_" + "a" * 58,
        code_verifier_encrypted="enc",
        redirect_uri="http://localhost:5174/cb",
        used=False,
        expires_at=now - timedelta(hours=2),
        created_at=now - timedelta(hours=3),
    )
    used_old_state = OAuthState(
        user_id=user.id,
        provider="microsoft",
        platform="web",
        state_hash="h_used_" + "b" * 57,
        code_verifier_encrypted="enc",
        redirect_uri="http://localhost:5174/cb",
        used=True,
        expires_at=now + timedelta(minutes=5),
        created_at=now - timedelta(hours=48),
    )
    active_state = OAuthState(
        user_id=user.id,
        provider="google",
        platform="web",
        state_hash="h_act_" + "c" * 58,
        code_verifier_encrypted="enc",
        redirect_uri="http://localhost:5174/cb",
        used=False,
        expires_at=now + timedelta(minutes=10),
        created_at=now,
    )
    db_session.add_all([expired_state, used_old_state, active_state])

    # 2. Active ConnectedAccount & OAuthToken
    conn = ConnectedAccount(
        user_id=user.id,
        provider="google",
        provider_user_id="sub-123",
        provider_email="worker.user@example.com",
        status="active",
    )
    db_session.add(conn)
    db_session.flush()
    tok = OAuthToken(
        connected_account_id=conn.id,
        access_token_encrypted="enc-access",
        refresh_token_encrypted="enc-refresh",
        encryption_key_id="k1",
    )
    db_session.add(tok)

    # 3. UrlCheck & MessageCheck (old vs recent)
    old_url = UrlCheck(
        user_id=user.id,
        url_hash="u1" * 32,
        domain="old.example",
        risk_score=10,
        risk_level="low",
        indicators=[],
        checked_at=now - timedelta(days=120),
    )
    new_url = UrlCheck(
        user_id=user.id,
        url_hash="u2" * 32,
        domain="new.example",
        risk_score=10,
        risk_level="low",
        indicators=[],
        checked_at=now - timedelta(days=5),
    )
    old_msg = MessageCheck(
        user_id=user.id,
        content_hash="m1" * 32,
        risk_score=10,
        risk_level="low",
        indicators=[],
        checked_at=now - timedelta(days=45),
    )
    new_msg = MessageCheck(
        user_id=user.id,
        content_hash="m2" * 32,
        risk_score=10,
        risk_level="low",
        indicators=[],
        checked_at=now - timedelta(days=2),
    )
    db_session.add_all([old_url, new_url, old_msg, new_msg])

    # 4. Unresolved Alert, AuditLog, IncidentReport (must NEVER be deleted)
    alert = Alert(
        user_id=user.id,
        severity=AlertSeverity.HIGH,
        category=AlertCategory.BREACH_EXPOSURE,
        title="Unresolved",
        message="Keep me",
        is_resolved=False,
        created_at=now - timedelta(days=365),
    )
    audit = AuditLog(
        actor_id=user.id,
        action="auth.login",
        details={},
        created_at=now - timedelta(days=365),
    )
    incident = IncidentReport(
        report_id="INF-CS-2025-000001",
        user_id=user.id,
        category=IncidentCategory.PHISHING,
        description="Old report",
        status=IncidentStatus.SUBMITTED,
        created_at=now - timedelta(days=365),
    )
    db_session.add_all([alert, audit, incident])

    # 5. JobExecution history (old succeeded, recent failure, running)
    ensure_scheduled_jobs(db_session)
    old_ok_exec = JobExecution(
        job_key="url_check_retention",
        worker_id="w0",
        status="succeeded",
        started_at=now - timedelta(days=60),
        finished_at=now - timedelta(days=60),
    )
    recent_fail_exec = JobExecution(
        job_key="url_check_retention",
        worker_id="w0",
        status="failed",
        started_at=now - timedelta(days=45),
        finished_at=now - timedelta(days=45),
        error_message="Recent failure to preserve",
    )
    running_exec = JobExecution(
        job_key="url_check_retention",
        worker_id="w0",
        status="running",
        started_at=now - timedelta(days=60),
    )
    db_session.add_all([old_ok_exec, recent_fail_exec, running_exec])
    db_session.commit()

    # Run retention cleanups
    assert cleanup_expired_oauth_states(db_session, grace_seconds=300, used_retention_hours=24) == 2
    assert cleanup_url_checks(db_session) == 1
    assert cleanup_message_checks(db_session) == 1
    assert cleanup_job_execution_history(db_session) == 1

    # Verify preserved records
    assert db_session.query(OAuthState).count() == 1
    assert db_session.get(OAuthState, active_state.id) is not None
    assert db_session.query(ConnectedAccount).count() == 1
    assert db_session.query(OAuthToken).count() == 1
    assert db_session.query(UrlCheck).count() == 1
    assert db_session.get(UrlCheck, new_url.id) is not None
    assert db_session.query(MessageCheck).count() == 1
    assert db_session.get(MessageCheck, new_msg.id) is not None
    assert db_session.query(Alert).count() == 1
    assert db_session.query(AuditLog).count() == 1
    assert db_session.query(IncidentReport).count() == 1
    assert db_session.get(JobExecution, recent_fail_exec.id) is not None
    assert db_session.get(JobExecution, running_exec.id) is not None


def test_worker_health_detects_stale_heartbeat_and_admin_rbac(client, db_session, auth_headers):
    # Citizen user gets 403
    resp = client.get("/api/v1/admin/worker/health", headers=auth_headers)
    assert resp.status_code == 403

    # Create admin user and log in
    admin_reg = client.post(
        "/api/v1/auth/register",
        json={"email": "admin.worker@example.com", "password": "AdminPassword123!", "full_name": "Admin"},
    )
    assert admin_reg.status_code == 201
    admin_user = db_session.query(User).filter(User.email == "admin.worker@example.com").one()
    admin_user.role = UserRole.ADMIN
    db_session.commit()

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin.worker@example.com", "password": "AdminPassword123!"},
    )
    assert login_resp.status_code == 200
    admin_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    # Stale heartbeat -> worker_running is False
    stale_hb = WorkerHeartbeat(
        worker_id="stale-worker-1",
        status="running",
        started_at=datetime.utcnow() - timedelta(hours=1),
        last_heartbeat_at=datetime.utcnow() - timedelta(minutes=10),
    )
    db_session.add(stale_hb)
    db_session.commit()

    health1 = client.get("/api/v1/admin/worker/health", headers=admin_headers)
    assert health1.status_code == 200
    assert health1.json()["worker_running"] is False

    # Fresh heartbeat -> worker_running is True
    upsert_worker_heartbeat(db_session, worker_id="live-worker-1", status="running")
    health2 = client.get("/api/v1/admin/worker/health", headers=admin_headers)
    assert health2.status_code == 200
    assert health2.json()["worker_running"] is True
    assert len(health2.json()["active_workers"]) == 1


def test_postgres_skip_locked_concurrent_job_claiming_and_fk_constraint():
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    test_job_key = f"pg_test_job_{uuid.uuid4().hex[:12]}"

    try:
        with SessionLocal() as setup_db:
            # Verify FK constraint rejects orphan JobExecution
            orphan = JobExecution(
                job_key="nonexistent_job_key",
                worker_id="w-fk",
                status="running",
            )
            setup_db.add(orphan)
            with pytest.raises(IntegrityError):
                setup_db.commit()
            setup_db.rollback()

            # Create a single due job in PostgreSQL
            setup_db.add(
                ScheduledJob(
                    job_key=test_job_key,
                    description="PostgreSQL SKIP LOCKED concurrency test job",
                    interval_seconds=3600,
                    status="idle",
                    next_run_at=datetime.utcnow() - timedelta(seconds=10),
                    max_attempts=3,
                )
            )
            setup_db.commit()

        # Pause any other due real jobs momentarily by racing only if they are not due,
        # or inspect specifically claims for `test_job_key`:
        # To isolate cleanly, claim `test_job_key` by setting all other jobs' next_run_at in the future?
        # Better: don't mutate real jobs — instead, claim in 6 threads and count executions created for `test_job_key`!
        # Wait: if real jobs are idle & due, threads could claim them; so let's run `claim_next_due_job` directly on a query filtered or check `test_job_key` executions!
        # Even cleaner: temporarily set `next_run_at` of existing jobs to +1h if needed? No, `worker` container might be running!
        # Instead, let's test PostgreSQL `FOR UPDATE SKIP LOCKED` directly in two concurrent sessions holding a transaction on `test_job_key`!
        barrier = threading.Barrier(2)
        results: list[str | None] = []

        def claim_with_hold(worker_name: str, hold_seconds: float):
            with SessionLocal() as session:
                q = (
                    session.query(ScheduledJob)
                    .filter(
                        ScheduledJob.job_key == test_job_key,
                        ScheduledJob.status == "idle",
                    )
                    .with_for_update(skip_locked=True)
                )
                job = q.first()
                barrier.wait(timeout=5)
                if job is None:
                    results.append(None)
                    return
                job.status = "running"
                job.locked_by = worker_name
                session.add(
                    JobExecution(
                        job_key=test_job_key,
                        worker_id=worker_name,
                        status="running",
                    )
                )
                time.sleep(hold_seconds)
                session.commit()
                results.append(worker_name)

        t1 = threading.Thread(target=claim_with_hold, args=("pg-w1", 0.3))
        t2 = threading.Thread(target=claim_with_hold, args=("pg-w2", 0.3))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert len([r for r in results if r is not None]) == 1
        assert len([r for r in results if r is None]) == 1

        with SessionLocal() as verify_db:
            exec_count = verify_db.query(JobExecution).filter(JobExecution.job_key == test_job_key).count()
            assert exec_count == 1
    finally:
        with SessionLocal() as cleanup_db:
            job = cleanup_db.get(ScheduledJob, test_job_key)
            if job is not None:
                cleanup_db.delete(job)
                cleanup_db.commit()
        engine.dispose()


def test_alembic_worker_migration_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_worker.db"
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
            from app.database import Base

            Base.metadata.create_all(bind=engine)
            command.stamp(alembic_cfg, "c1e7f4a92b0d")

            command.downgrade(alembic_cfg, "a4c9e1b23d5f")
            tables_down = set(inspect(engine).get_table_names())
            assert "scheduled_jobs" not in tables_down
            assert "job_executions" not in tables_down
            assert "worker_heartbeats" not in tables_down

            command.upgrade(alembic_cfg, "head")
            tables_head = set(inspect(engine).get_table_names())
            assert {"scheduled_jobs", "job_executions", "worker_heartbeats"}.issubset(tables_head)
            engine.dispose()
    finally:
        get_settings.cache_clear()
