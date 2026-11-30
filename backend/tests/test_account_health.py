import logging
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.core.crypto import get_token_cipher
from app.database import Base
from app.models.alert import Alert, AlertCategory, AlertSeverity
from app.models.oauth import ConnectedAccount, OAuthToken
from app.models.user import User
from app.services.account_health import (
    AccountHealthStatus,
    claim_due_connected_accounts,
    run_account_health_checks,
)
from app.services.oauth_google import EncryptedOAuthTokens, GoogleTokenRefreshError
from app.services.oauth_microsoft import MicrosoftTokenRefreshError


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
def health_env(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", key)
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


def _create_user(db_session, email: str) -> User:
    user = User(email=email, password_hash="not-a-real-hash", full_name="Health User")
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _create_connected_account(
    db_session,
    user_id: str,
    *,
    provider: str = "google",
    status: str = "active",
    expires_at: datetime | None = None,
    has_token: bool = True,
    has_refresh_token: bool = True,
    next_health_check_at: datetime | None = None,
) -> ConnectedAccount:
    cipher = get_token_cipher()
    acc = ConnectedAccount(
        user_id=user_id,
        provider=provider,
        provider_user_id=f"{provider}-{uuid.uuid4().hex[:10]}",
        provider_email=f"{provider}.user@example.com",
        provider_email_verified=True,
        display_name=f"{provider.title()} Citizen",
        scopes="openid email profile",
        status=status,
        next_health_check_at=next_health_check_at or (datetime.now(timezone.utc) - timedelta(minutes=1)),
    )
    db_session.add(acc)
    db_session.flush()
    if has_token:
        db_session.add(
            OAuthToken(
                connected_account_id=acc.id,
                access_token_encrypted=cipher.encrypt("old-access-token"),
                refresh_token_encrypted=cipher.encrypt("old-refresh-token") if has_refresh_token else None,
                encryption_key_id=cipher.key_id,
                token_type="Bearer",
                expires_at=(expires_at.replace(tzinfo=None) if expires_at else None),
            )
        )
    db_session.commit()
    db_session.refresh(acc)
    return acc


def test_healthy_account_skips_refresh_when_token_valid(db_session, health_env):
    user = _create_user(db_session, "healthy@example.com")
    acc = _create_connected_account(
        db_session,
        user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
    )

    assert run_account_health_checks(db_session, worker_id="w-healthy") == 1
    db_session.refresh(acc)
    assert acc.health_status == AccountHealthStatus.HEALTHY.value
    assert acc.last_refresh_status == "skipped"
    assert acc.last_successful_health_check_at is not None
    assert acc.next_health_check_at is not None
    assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 0


def test_expired_access_token_refreshes_for_google_and_microsoft(db_session, health_env):
    cipher = get_token_cipher()
    user = _create_user(db_session, "refresh@example.com")
    g_acc = _create_connected_account(
        db_session,
        user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    m_acc = _create_connected_account(
        db_session,
        user.id,
        provider="microsoft",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    class _FakeGoogle:
        async def refresh_access_token(self, encrypted_refresh: str) -> EncryptedOAuthTokens:
            return EncryptedOAuthTokens(
                access_token_encrypted=cipher.encrypt("new-google-access"),
                refresh_token_encrypted=encrypted_refresh,
                encryption_key_id=cipher.key_id,
                token_type="Bearer",
                expires_at=datetime.utcnow() + timedelta(hours=1),
                scopes="openid email profile",
            )

    class _FakeMicrosoft:
        async def refresh_access_token(self, encrypted_refresh: str, **_kw) -> EncryptedOAuthTokens:
            return EncryptedOAuthTokens(
                access_token_encrypted=cipher.encrypt("new-ms-access"),
                refresh_token_encrypted=cipher.encrypt("new-ms-refresh"),
                encryption_key_id=cipher.key_id,
                token_type="Bearer",
                expires_at=datetime.utcnow() + timedelta(hours=1),
                scopes="openid profile email User.Read",
            )

    assert (
        run_account_health_checks(
            db_session,
            worker_id="w-ref",
            google_service=_FakeGoogle(),
            microsoft_service=_FakeMicrosoft(),
        )
        == 2
    )

    db_session.refresh(g_acc)
    db_session.refresh(m_acc)
    assert g_acc.health_status == "healthy"
    assert g_acc.last_refresh_status == "succeeded"
    assert g_acc.token.last_refreshed_at is not None
    assert cipher.decrypt(g_acc.token.access_token_encrypted) == "new-google-access"
    assert m_acc.health_status == "healthy"
    assert m_acc.last_refresh_status == "succeeded"
    assert cipher.decrypt(m_acc.token.refresh_token_encrypted) == "new-ms-refresh"


def test_revoked_refresh_token_marks_needs_reauth_and_deduplicates_alerts(db_session, health_env):
    user = _create_user(db_session, "revoked@example.com")
    g_acc = _create_connected_account(
        db_session,
        user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    m_acc = _create_connected_account(
        db_session,
        user.id,
        provider="microsoft",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    class _RevokedGoogle:
        async def refresh_access_token(self, _enc: str):
            raise GoogleTokenRefreshError("Google OAuth token_refresh rejected by provider (invalid_grant).")

    class _RevokedMicrosoft:
        async def refresh_access_token(self, _enc: str, **_kw):
            raise MicrosoftTokenRefreshError("Microsoft token refresh rejected by provider (invalid_grant).")

    assert (
        run_account_health_checks(
            db_session,
            worker_id="w-rev",
            google_service=_RevokedGoogle(),
            microsoft_service=_RevokedMicrosoft(),
        )
        == 2
    )

    db_session.refresh(g_acc)
    db_session.refresh(m_acc)
    assert g_acc.health_status == "needs_reauth"
    assert g_acc.last_error_code == "refresh_token_revoked"
    assert g_acc.next_health_check_at is None
    assert m_acc.health_status == "needs_reauth"

    alerts = db_session.query(Alert).filter(Alert.user_id == user.id, Alert.category == AlertCategory.ACCOUNT).all()
    assert len(alerts) == 2
    titles = {a.title for a in alerts}
    assert "Google account requires reconnection" in titles
    assert "Microsoft account requires reconnection" in titles
    assert all(a.severity == AlertSeverity.HIGH for a in alerts)
    assert all(a.action_url == "/connected-accounts" for a in alerts)
    # Tokens must never appear in alerts
    assert "old-access-token" not in str([a.message for a in alerts])


def test_transient_timeout_retries_with_backoff_and_alerts_after_max(db_session, health_env, monkeypatch):
    monkeypatch.setenv("ACCOUNT_HEALTH_MAX_RETRIES", "2")
    get_settings.cache_clear()
    try:
        user = _create_user(db_session, "timeout@example.com")
        acc = _create_connected_account(
            db_session,
            user.id,
            provider="google",
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        )

        class _TimeoutGoogle:
            async def refresh_access_token(self, _enc: str):
                raise GoogleTokenRefreshError("Google OAuth token_refresh timed out.")

        # 1st attempt -> WARNING + backoff, no alert yet
        assert run_account_health_checks(db_session, worker_id="w-t1", google_service=_TimeoutGoogle()) == 1
        db_session.refresh(acc)
        assert acc.health_status == "warning"
        assert acc.health_retry_count == 1
        assert acc.next_health_check_at is not None
        assert db_session.query(Alert).filter(Alert.user_id == user.id).count() == 0

        # 2nd attempt (max_retries=2) -> WARNING + stops retrying + emits MEDIUM alert
        acc.next_health_check_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db_session.commit()
        assert run_account_health_checks(db_session, worker_id="w-t2", google_service=_TimeoutGoogle()) == 1
        db_session.refresh(acc)
        assert acc.health_retry_count == 2
        assert acc.next_health_check_at is None
        alerts = db_session.query(Alert).filter(Alert.user_id == user.id).all()
        assert len(alerts) == 1
        assert alerts[0].title == "Connected account health check failed"
        assert alerts[0].severity == AlertSeverity.MEDIUM
    finally:
        get_settings.cache_clear()


def test_missing_credentials_and_disconnected_accounts(db_session, health_env):
    user = _create_user(db_session, "missing@example.com")
    no_tok = _create_connected_account(db_session, user.id, has_token=False)
    disconnected = _create_connected_account(db_session, user.id, status="disconnected")

    assert run_account_health_checks(db_session, worker_id="w-miss") == 1
    db_session.refresh(no_tok)
    db_session.refresh(disconnected)
    assert no_tok.health_status == "needs_reauth"
    assert no_tok.last_error_code == "missing_oauth_tokens"
    assert disconnected.last_health_check_at is None


def test_cross_user_health_endpoint_ownership_and_no_tokens(client, db_session, auth_headers, health_env):
    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    other_user = _create_user(db_session, "other.oauth@example.com")

    own_acc = _create_connected_account(
        db_session,
        primary_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    other_acc = _create_connected_account(
        db_session,
        other_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    assert client.get(f"/api/v1/oauth/accounts/{other_acc.id}/health", headers=auth_headers).status_code == 404
    own_resp = client.get(f"/api/v1/oauth/accounts/{own_acc.id}/health", headers=auth_headers)
    assert own_resp.status_code == 200
    body = own_resp.json()
    assert body["health_status"] == "unknown"
    assert body["refresh_token_available"] is True
    assert "access_token_encrypted" not in own_resp.text
    assert "refresh_token_encrypted" not in own_resp.text
    assert "old-access-token" not in own_resp.text


def test_postgres_skip_locked_account_health_claiming(health_env):
    db_url = get_settings().DATABASE_URL
    if not db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL database not configured in this environment")

    engine = create_engine(db_url)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    ephemeral_email = f"pg.acct.health.{uuid.uuid4().hex[:10]}@example.com"
    user_id = None

    try:
        with SessionLocal() as db:
            user = _create_user(db, ephemeral_email)
            user_id = user.id
            acc = _create_connected_account(
                db,
                user_id,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
            target_id = acc.id

        barrier = threading.Barrier(2)
        claims: dict[str, list[str]] = {"w1": [], "w2": []}

        def worker(wname: str):
            with SessionLocal() as session:
                barrier.wait(timeout=5)
                items = claim_due_connected_accounts(
                    session,
                    worker_id=wname,
                    batch_size=10,
                    lock_seconds=60,
                )
                claims[wname] = [i.account_id for i in items if i.account_id == target_id]

        t1 = threading.Thread(target=worker, args=("w1",))
        t2 = threading.Thread(target=worker, args=("w2",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert len(claims["w1"]) + len(claims["w2"]) == 1
    finally:
        if user_id is not None:
            with SessionLocal() as cleanup_db:
                u = cleanup_db.get(User, user_id)
                if u is not None:
                    cleanup_db.delete(u)
                    cleanup_db.commit()
        engine.dispose()


def test_alembic_account_health_migration_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_file = tmp_path / "alembic_acct_health.db"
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
            command.stamp(alembic_cfg, "b7e3c9d12a4f")

            command.downgrade(alembic_cfg, "f1b4d8e29a3c")
            ca_down = {c["name"] for c in inspect(engine).get_columns("connected_accounts")}
            ot_down = {c["name"] for c in inspect(engine).get_columns("oauth_tokens")}
            assert "health_status" not in ca_down
            assert "last_refreshed_at" not in ot_down

            command.upgrade(alembic_cfg, "head")
            ca_head = {c["name"] for c in inspect(engine).get_columns("connected_accounts")}
            ot_head = {c["name"] for c in inspect(engine).get_columns("oauth_tokens")}
            assert {"health_status", "last_health_check_at", "last_successful_health_check_at"}.issubset(ca_head)
            assert "last_refreshed_at" in ot_head
            engine.dispose()
    finally:
        get_settings.cache_clear()


def test_refresh_account_health_endpoint_auth_and_ownership(client, db_session, auth_headers, health_env):
    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    other_user = _create_user(db_session, "other.refresh@example.com")
    own_acc = _create_connected_account(
        db_session,
        primary_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    other_acc = _create_connected_account(
        db_session,
        other_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    assert client.post(f"/api/v1/oauth/accounts/{own_acc.id}/health/refresh").status_code == 401
    assert (
        client.post(f"/api/v1/oauth/accounts/{other_acc.id}/health/refresh", headers=auth_headers).status_code == 404
    )


def test_refresh_account_health_endpoint_succeeds_and_updates_state(client, db_session, auth_headers, health_env):
    from app.api.routes.oauth import get_google_oauth_service
    from app.main import app

    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    acc = _create_connected_account(
        db_session,
        primary_user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=10),
    )
    cipher = get_token_cipher()

    class _FakeGoogleService:
        async def refresh_access_token(self, encrypted_refresh: str) -> EncryptedOAuthTokens:
            assert cipher.decrypt(encrypted_refresh) == "old-refresh-token"
            return EncryptedOAuthTokens(
                access_token_encrypted=cipher.encrypt("new-secret-access-token"),
                refresh_token_encrypted=cipher.encrypt("new-secret-refresh-token"),
                encryption_key_id=cipher.key_id,
                token_type="Bearer",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                scopes="openid email",
            )

    app.dependency_overrides[get_google_oauth_service] = lambda: _FakeGoogleService()
    try:
        resp = client.post(f"/api/v1/oauth/accounts/{acc.id}/health/refresh", headers=auth_headers)
    finally:
        app.dependency_overrides.pop(get_google_oauth_service, None)

    assert resp.status_code == 200
    body = resp.json()
    assert body["health_status"] == AccountHealthStatus.HEALTHY.value
    assert body["last_refresh_status"] == "succeeded"
    assert body["last_health_check_at"] is not None
    db_session.refresh(acc)
    assert acc.token is not None and acc.token.last_refreshed_at is not None
    assert "new-secret-access-token" not in resp.text
    assert "new-secret-refresh-token" not in resp.text
    assert "old-refresh-token" not in resp.text


def test_refresh_account_health_endpoint_marks_revoked_token_needs_reauth(client, db_session, auth_headers, health_env):
    from app.api.routes.oauth import get_google_oauth_service
    from app.main import app

    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    acc = _create_connected_account(
        db_session,
        primary_user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=10),
    )

    class _RevokedGoogleService:
        async def refresh_access_token(self, _encrypted_refresh: str) -> EncryptedOAuthTokens:
            raise GoogleTokenRefreshError("Google OAuth token_refresh rejected by provider (invalid_grant).")

    app.dependency_overrides[get_google_oauth_service] = lambda: _RevokedGoogleService()
    try:
        resp = client.post(f"/api/v1/oauth/accounts/{acc.id}/health/refresh", headers=auth_headers)
    finally:
        app.dependency_overrides.pop(get_google_oauth_service, None)

    assert resp.status_code == 200
    body = resp.json()
    assert body["health_status"] == AccountHealthStatus.NEEDS_REAUTH.value
    assert body["last_refresh_status"] == "failed"
    assert body["last_error_code"] == "refresh_token_revoked"
    assert "old-refresh-token" not in resp.text


def test_provider_http_error_matrix_google_and_microsoft(db_session, health_env, monkeypatch):
    import httpx
    from urllib.parse import parse_qs
    from app.services.account_health import (
        AccountHealthCheckOutcome,
        ClaimedAccountHealthCheck,
        _evaluate_account_health_external,
        apply_account_health_outcome,
    )
    from app.services.oauth_google import GoogleOAuthService
    from app.services.oauth_microsoft import MicrosoftOAuthService

    monkeypatch.setenv("GOOGLE_CLIENT_ID", "g-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "g-client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://localhost:5174/oauth/google/callback")
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "m-web-client-id")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "m-web-secret")
    monkeypatch.setenv("MICROSOFT_REDIRECT_URI", "http://localhost:5174/oauth/microsoft/callback")
    get_settings.cache_clear()

    cipher = get_token_cipher()
    enc_refresh = cipher.encrypt("refresh-secret-value")

    scenarios = [
        (400, {"error": "invalid_grant", "error_description": "SECRET_LEAK_TOKEN"}, AccountHealthStatus.NEEDS_REAUTH.value, "refresh_token_revoked", None),
        (400, {"error": "invalid_client", "error_description": "SECRET_LEAK_TOKEN"}, AccountHealthStatus.NEEDS_REAUTH.value, "refresh_token_revoked", None),
        (401, {"error": "unauthorized"}, AccountHealthStatus.NEEDS_REAUTH.value, "refresh_token_revoked", None),
        (403, {"error": "access_denied"}, AccountHealthStatus.NEEDS_REAUTH.value, "refresh_token_revoked", None),
        (429, {"error": "temporarily_unavailable"}, AccountHealthStatus.WARNING.value, "provider_rate_limited", 300),
        (503, {"error": "server_error"}, AccountHealthStatus.WARNING.value, "provider_refresh_failed", None),
    ]

    for status_code, payload, expected_health, expected_err, retry_after in scenarios:
        headers = {"Retry-After": str(retry_after)} if retry_after else {}

        def _handler(_request: httpx.Request, sc=status_code, pl=payload, hdrs=headers) -> httpx.Response:
            return httpx.Response(sc, json=pl, headers=hdrs)

        g_svc = GoogleOAuthService(
            settings=get_settings(),
            http_client_factory=lambda h=_handler: httpx.AsyncClient(transport=httpx.MockTransport(h)),
        )
        m_svc = MicrosoftOAuthService(
            settings=get_settings(),
            http_client_factory=lambda h=_handler: httpx.AsyncClient(transport=httpx.MockTransport(h)),
        )

        for provider in ("google", "microsoft"):
            item = ClaimedAccountHealthCheck(
                account_id=f"acc-{provider}-{status_code}",
                user_id="u-1",
                provider=provider,
                platform="web",
                has_token=True,
                access_token_expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
                refresh_token_encrypted=enc_refresh,
            )
            outcome = _evaluate_account_health_external(item, google_service=g_svc, microsoft_service=m_svc)
            assert outcome.health_status == expected_health
            assert outcome.error_code == expected_err
            assert outcome.retry_after_seconds == retry_after
            assert "SECRET_LEAK_TOKEN" not in (outcome.error_code or "")

    # Network timeout -> transient WARNING
    def _timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    g_timeout = GoogleOAuthService(
        settings=get_settings(),
        http_client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(_timeout_handler)),
    )
    timeout_item = ClaimedAccountHealthCheck(
        account_id="acc-timeout",
        user_id="u-1",
        provider="google",
        platform="web",
        has_token=True,
        access_token_expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        refresh_token_encrypted=enc_refresh,
    )
    timeout_outcome = _evaluate_account_health_external(timeout_item, google_service=g_timeout)
    assert timeout_outcome.health_status == AccountHealthStatus.WARNING.value
    assert timeout_outcome.is_transient_failure is True

    # 429 Retry-After respected in next_health_check_at scheduling
    user = _create_user(db_session, "ratelimit@example.com")
    acc = _create_connected_account(db_session, user.id, provider="google")
    now = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
    apply_account_health_outcome(
        db_session,
        account_id=acc.id,
        outcome=AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.WARNING.value,
            refresh_status="failed",
            error_code="provider_rate_limited",
            is_transient_failure=True,
            retry_after_seconds=300,
        ),
        now=now,
    )
    db_session.refresh(acc)
    assert acc.health_status == AccountHealthStatus.WARNING.value
    assert acc.next_health_check_at.replace(tzinfo=timezone.utc) >= now + timedelta(seconds=300)
    get_settings.cache_clear()


def test_microsoft_mobile_platforms_refresh_without_client_secret(db_session, health_env, monkeypatch):
    import httpx
    from urllib.parse import parse_qs
    from app.services.account_health import ClaimedAccountHealthCheck, _evaluate_account_health_external
    from app.services.oauth_microsoft import MicrosoftOAuthService

    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "ms-web-id")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "ms-web-secret")
    monkeypatch.setenv("MICROSOFT_REDIRECT_URI", "http://localhost:5174/oauth/microsoft/callback")
    monkeypatch.setenv("MICROSOFT_MOBILE_CLIENT_ID", "ms-mobile-id")
    monkeypatch.setenv("MICROSOFT_ANDROID_REDIRECT_URI", "infora://oauth/microsoft/callback")
    monkeypatch.setenv("MICROSOFT_IOS_REDIRECT_URI", "infora://oauth/microsoft/callback")
    get_settings.cache_clear()

    cipher = get_token_cipher()
    captured_forms: dict[str, dict[str, list[str]]] = {}

    for platform in ("web", "android", "ios"):
        def _handler(request: httpx.Request, plat=platform) -> httpx.Response:
            captured_forms[plat] = parse_qs(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "access_token": f"new-access-{plat}",
                    "refresh_token": f"new-refresh-{plat}",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )

        svc = MicrosoftOAuthService(
            settings=get_settings(),
            http_client_factory=lambda h=_handler: httpx.AsyncClient(transport=httpx.MockTransport(h)),
        )
        item = ClaimedAccountHealthCheck(
            account_id=f"acc-ms-{platform}",
            user_id="u-1",
            provider="microsoft",
            platform=platform,
            has_token=True,
            access_token_expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            refresh_token_encrypted=cipher.encrypt("old-ms-refresh"),
        )
        outcome = _evaluate_account_health_external(item, microsoft_service=svc)
        assert outcome.health_status == AccountHealthStatus.HEALTHY.value
        assert outcome.new_tokens is not None

    assert captured_forms["web"]["client_id"] == ["ms-web-id"]
    assert captured_forms["web"]["client_secret"] == ["ms-web-secret"]
    assert captured_forms["android"]["client_id"] == ["ms-mobile-id"]
    assert "client_secret" not in captured_forms["android"]
    assert captured_forms["ios"]["client_id"] == ["ms-mobile-id"]
    assert "client_secret" not in captured_forms["ios"]
    get_settings.cache_clear()


def test_manual_refresh_concurrent_lock_and_stale_token_protection(client, db_session, auth_headers, health_env):
    from app.services.account_health import AccountHealthCheckOutcome, apply_account_health_outcome

    primary_user = db_session.query(User).filter(User.email == "test.user@example.com").one()
    acc = _create_connected_account(
        db_session,
        primary_user.id,
        provider="google",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=10),
    )
    acc.health_locked_by = "worker-other"
    acc.health_locked_until = datetime.now(timezone.utc) + timedelta(minutes=5)
    db_session.commit()

    resp = client.post(f"/api/v1/oauth/accounts/{acc.id}/health/refresh", headers=auth_headers)
    assert resp.status_code == 409

    # Stale token outcome must not overwrite a newer rotated refresh token
    cipher = get_token_cipher()
    newer_refresh_enc = cipher.encrypt("brand-new-rotated-refresh")
    acc.token.refresh_token_encrypted = newer_refresh_enc
    acc.health_locked_until = None
    db_session.commit()

    applied = apply_account_health_outcome(
        db_session,
        account_id=acc.id,
        outcome=AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.NEEDS_REAUTH.value,
            refresh_status="failed",
            error_code="refresh_token_revoked",
            is_permanent_auth_failure=True,
        ),
        expected_refresh_token_encrypted=cipher.encrypt("stale-old-refresh"),
    )
    assert applied is False
    db_session.refresh(acc)
    assert cipher.decrypt(acc.token.refresh_token_encrypted) == "brand-new-rotated-refresh"


def test_alert_recovery_and_security_score_isolation(db_session, health_env):
    from app.services.account_health import AccountHealthCheckOutcome, apply_account_health_outcome
    from app.services.security_score import calculate_security_score

    user = _create_user(db_session, "recovery@example.com")
    acc = _create_connected_account(db_session, user.id, provider="google")

    baseline_score = calculate_security_score(db_session, user)

    apply_account_health_outcome(
        db_session,
        account_id=acc.id,
        outcome=AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.NEEDS_REAUTH.value,
            refresh_status="failed",
            error_code="refresh_token_revoked",
            is_permanent_auth_failure=True,
        ),
    )
    open_alert = (
        db_session.query(Alert)
        .filter(Alert.user_id == user.id, Alert.dedupe_key == f"account_reauth:{acc.id}")
        .one()
    )
    assert open_alert.is_resolved is False

    # Unsupported/external provider states must not deduct Security Score points
    after_reauth_score = calculate_security_score(db_session, user)
    assert after_reauth_score.score == baseline_score.score

    # Recovering to HEALTHY must resolve open account health alerts
    apply_account_health_outcome(
        db_session,
        account_id=acc.id,
        outcome=AccountHealthCheckOutcome(
            health_status=AccountHealthStatus.HEALTHY.value,
            refresh_status="succeeded",
        ),
    )
    db_session.refresh(open_alert)
    assert open_alert.is_resolved is True
    assert open_alert.resolved_at is not None


