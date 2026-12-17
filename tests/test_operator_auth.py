from datetime import datetime, timedelta, timezone
import json

import pytest

import dashboard
from dashboard_store import DashboardStore
from operator_auth import (
    McpCallerBinding,
    OperatorAuthError,
    OperatorAuthService,
    hash_operator_password,
    normalize_operator_auth_config,
)


def _auth_cfg(tmp_path, *, enabled=True, role="approver", extra_auth=None, extra_cfg=None):
    pw_hash = hash_operator_password("Strong-Operator-Pass!2026")
    auth_cfg = {
        "enabled": enabled,
        "session_ttl_seconds": 3600,
        "reauth_window_seconds": 300,
        "max_failed_logins": 3,
        "lockout_seconds": 300,
        "bootstrap_operator": {
            "operator_id": "op-1",
            "username": "soc-admin",
            "role": role,
            "password_hash": pw_hash,
        },
    }
    if extra_auth:
        auth_cfg.update(extra_auth)
    cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 5},
        "wazuh_indexer": {
            "host": "192.0.2.10", "port": 9200, "protocol": "https",
            "user": "reader", "password": "secret", "verify_ssl": False,
        },
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "notifications": {
            "telegram": {"env_file": "telegram.test-missing.env"},
            "gmail": {"env_file": "gmail.test-missing.env"},
        },
        "dashboard": {
            "host": "127.0.0.1", "port": 8765,
            "database_path": str(tmp_path / "dashboard.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
            "max_pending_jobs": 5, "max_job_history": 50,
        },
        "operator_auth": auth_cfg,
    }
    if extra_cfg:
        cfg.update(extra_cfg)
    return cfg


def test_config_rejects_plaintext_password_and_remediation_without_auth(tmp_path):
    with pytest.raises(ValueError, match="plaintext password"):
        normalize_operator_auth_config({
            "operator_auth": {
                "enabled": True,
                "bootstrap_operator": {
                    "operator_id": "op-1",
                    "username": "soc-admin",
                    "role": "approver",
                    "password": "plaintext-not-allowed",
                },
            }
        })

    with pytest.raises(ValueError, match="operator_auth.enabled=true"):
        normalize_operator_auth_config({
            "operator_auth": {"enabled": False},
            "remediation": {"enabled": True},
        })

    with pytest.raises(ValueError, match="12..256"):
        hash_operator_password("short")


def test_session_lifecycle_expiry_lockout_logout_and_audit_sanitization(tmp_path):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    store = DashboardStore(tmp_path / "dashboard.db")
    cfg = _auth_cfg(tmp_path)
    svc = OperatorAuthService(store, cfg, clock=lambda: now[0])

    # Lockout after max_failed_logins (3)
    for _ in range(3):
        with pytest.raises(OperatorAuthError) as exc_info:
            svc.authenticate("soc-admin", "wrong-password")
        assert exc_info.value.code == "invalid_credentials"

    with pytest.raises(OperatorAuthError) as locked_exc:
        svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    assert locked_exc.value.code == "account_locked"
    assert locked_exc.value.http_status == 429

    # Advance past lockout window -> valid login succeeds
    now[0] += timedelta(seconds=301)
    token1, ctx1 = svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    assert ctx1.role == "approver"
    assert ctx1.reauth_at is None
    assert svc.verify_session(token1).session_id == ctx1.session_id

    # Step-up reauth rotates session & issues new CSRF token
    now[0] += timedelta(seconds=30)
    token2, ctx2 = svc.reauthenticate(token1, "Strong-Operator-Pass!2026")
    assert token2 != token1
    assert ctx2.session_id != ctx1.session_id
    assert ctx2.csrf_token != ctx1.csrf_token
    assert ctx2.reauth_at is not None

    with pytest.raises(OperatorAuthError) as old_exc:
        svc.verify_session(token1)
    assert old_exc.value.code == "session_revoked"

    # Logout invalidates rotated session
    svc.logout(token2)
    with pytest.raises(OperatorAuthError) as logout_exc:
        svc.verify_session(token2)
    assert logout_exc.value.code == "session_revoked"

    # Session expiry check
    token3, _ = svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    now[0] += timedelta(seconds=3601)
    with pytest.raises(OperatorAuthError) as exp_exc:
        svc.verify_session(token3)
    assert exp_exc.value.code == "session_expired"

    # Audit ledger never records password, hash, raw token or CSRF token
    events = svc.list_audit_events(limit=50)
    assert events
    serialized = json.dumps(events)
    assert "Strong-Operator-Pass!2026" not in serialized
    assert token1 not in serialized
    assert token2 not in serialized
    assert token3 not in serialized
    assert "scrypt:" not in serialized


def test_role_downgrade_and_step_up_policy_enforced(tmp_path):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    store = DashboardStore(tmp_path / "dashboard.db")
    svc = OperatorAuthService(store, _auth_cfg(tmp_path, role="approver"), clock=lambda: now[0])

    token, ctx = svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    svc.require_permission(ctx, "review", risk_level="low")

    # Medium risk requires recent step-up reauth; initial login has reauth_at=None
    with pytest.raises(OperatorAuthError) as step_exc:
        svc.require_permission(ctx, "confirm", risk_level="medium")
    assert step_exc.value.code == "step_up_required"

    # After reauth, medium risk succeeds within reauth_window_seconds
    token2, ctx2 = svc.reauthenticate(token, "Strong-Operator-Pass!2026")
    svc.require_permission(ctx2, "confirm", risk_level="medium")

    # High risk is ALWAYS rejected fail-closed (no pseudo-MFA two-clicks)
    with pytest.raises(OperatorAuthError) as high_exc:
        svc.require_permission(ctx2, "confirm", risk_level="high")
    assert high_exc.value.code == "step_up_unsupported"

    # Advance beyond reauth_window_seconds -> medium risk expires cleanly
    now[0] += timedelta(seconds=301)
    with pytest.raises(OperatorAuthError) as expired_step:
        svc.require_permission(ctx2, "confirm", risk_level="medium")
    assert expired_step.value.code == "step_up_required"

    # Downgrade operator mid-session -> immediate invalidation via role_version mismatch
    svc.update_operator_role("op-1", "viewer", actor_id="host_cli")
    with pytest.raises(OperatorAuthError) as role_exc:
        svc.verify_session(token2)
    assert role_exc.value.code == "role_changed"


def test_mcp_binding_and_worker_identity_isolation(tmp_path):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    store = DashboardStore(tmp_path / "dashboard.db")
    svc = OperatorAuthService(store, _auth_cfg(tmp_path, role="reviewer"), clock=lambda: now[0])

    _, ctx = svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    binding = svc.create_mcp_binding(ctx, "req-ssh-1", ttl_seconds=300)
    binding.verify(now=now[0])

    tampered = McpCallerBinding(**{**binding.__dict__, "operator_id": "other-op", "role": "admin"})
    with pytest.raises(OperatorAuthError) as tamper_exc:
        tampered.verify(now=now[0])
    assert tamper_exc.value.code == "unauthenticated"

    worker = svc.create_worker_identity("block-worker-1")
    worker.assert_capability("execute_approved_plan")
    assert worker.kind == "worker"
    with pytest.raises(OperatorAuthError):
        worker.assert_capability("review")


def test_http_auth_cookies_csrf_rbac_get_non_mutation_and_settings_protection(tmp_path):
    cfg = _auth_cfg(tmp_path, enabled=True, role="viewer")
    pw_approver = hash_operator_password("Approver-Strong-Pass!99")
    app = dashboard.create_app(cfg=cfg, start_runtime=False)
    auth_svc = app.config["OPERATOR_AUTH_SERVICE"]
    auth_svc.bootstrap_operator(
        operator_id="op-2",
        username="soc-approver",
        password_hash=pw_approver,
        role="approver",
    )
    client = app.test_client()

    # Unauthenticated calls fail on protected APIs & settings
    assert client.get("/api/jobs").status_code == 401
    assert client.post("/api/notifications/telegram/settings", json={"confirm": True}).status_code == 401
    status_before = client.get("/api/auth/status").get_json()
    assert status_before["enabled"] is True
    assert status_before["authenticated"] is False

    # Viewer logs in: inspect cookie flags (HttpOnly, SameSite=Strict) and GET non-mutation
    login_resp = client.post("/api/auth/login", json={"username": "soc-admin", "password": "Strong-Operator-Pass!2026"})
    assert login_resp.status_code == 200
    cookie_header = "; ".join(login_resp.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookie_header
    assert "SameSite=Strict" in cookie_header
    viewer_csrf = login_resp.get_json()["csrf_token"]

    # HTTPS transport sets Secure attribute (separate client to keep cookie jar intact)
    https_login = app.test_client().post(
        "/api/auth/login",
        json={"username": "soc-admin", "password": "Strong-Operator-Pass!2026"},
        base_url="https://localhost:8765",
    )
    assert "Secure" in "; ".join(https_login.headers.getlist("Set-Cookie"))

    # Missing CSRF fails 403
    no_csrf = client.post("/api/jobs", json={"preset_seconds": 300, "model": "qwen2.5:3b"})
    assert no_csrf.status_code == 403
    assert no_csrf.get_json()["code"] == "csrf_invalid"

    # Viewer with valid CSRF can GET but cannot create jobs or mutate notification settings
    assert client.get("/api/jobs").status_code == 200
    viewer_post = client.post(
        "/api/jobs",
        json={"preset_seconds": 300, "model": "qwen2.5:3b"},
        headers={"X-CSRF-Token": viewer_csrf},
    )
    assert viewer_post.status_code == 403
    assert viewer_post.get_json()["code"] == "forbidden_role"

    viewer_settings = client.post(
        "/api/notifications/telegram/settings",
        json={"confirm": True, "bot_token": "123:abc", "chat_id": "456"},
        headers={"X-CSRF-Token": viewer_csrf},
    )
    assert viewer_settings.status_code == 403

    # Logout must clear cookie and revoke session
    logout_resp = client.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": viewer_csrf})
    assert logout_resp.status_code == 200
    assert client.get("/api/jobs").status_code == 401

    # Approver logs in -> allowed to create job and check audit log, still blocked by CSRF if forged
    app_login = client.post("/api/auth/login", json={"username": "soc-approver", "password": "Approver-Strong-Pass!99"})
    assert app_login.status_code == 200
    app_csrf = app_login.get_json()["csrf_token"]

    # GET to POST-only endpoint cannot mutate state
    assert client.get("/api/auth/logout").status_code == 405
    assert client.get("/api/jobs/review/bulk").status_code == 405

    job_resp = client.post(
        "/api/jobs",
        json={"preset_seconds": 300, "model": "qwen2.5:3b"},
        headers={"X-CSRF-Token": app_csrf},
    )
    assert job_resp.status_code == 202
    assert client.get("/api/auth/audit").status_code == 200

    # Revoke-all ends session immediately
    revoke_resp = client.post("/api/auth/revoke-all", json={"confirm": True}, headers={"X-CSRF-Token": app_csrf})
    assert revoke_resp.status_code == 200
    assert client.get("/api/jobs").status_code == 401


def test_disabled_auth_keeps_loopback_compatibility(tmp_path):
    cfg = _auth_cfg(tmp_path, enabled=False)
    app = dashboard.create_app(cfg=cfg, start_runtime=False)
    client = app.test_client()

    status = client.get("/api/auth/status").get_json()
    assert status["enabled"] is False
    assert client.get("/api/jobs").status_code == 200
    assert client.post("/api/jobs", json={"preset_seconds": 300, "model": "qwen2.5:3b"}).status_code == 202
    assert client.post("/api/auth/login", json={"username": "soc-admin", "password": "Strong-Operator-Pass!2026"}).status_code == 403


def test_login_attempts_against_locked_or_disabled_accounts_are_audited(tmp_path):
    """RT-04 (#65 L18): a 429/403 rejection must leave an audit row; it used to roll back."""
    now = [datetime(2026, 12, 16, 14, 0, 0, tzinfo=timezone.utc)]
    store = DashboardStore(tmp_path / "dashboard.db")
    svc = OperatorAuthService(store, _auth_cfg(tmp_path), clock=lambda: now[0])

    for _ in range(3):
        with pytest.raises(OperatorAuthError):
            svc.authenticate("soc-admin", "wrong-password")
    before = len(svc.list_audit_events(limit=200))

    for _ in range(2):  # brute force continues during the lockout window
        with pytest.raises(OperatorAuthError) as locked:
            svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
        assert locked.value.code == "account_locked"
    events = svc.list_audit_events(limit=200)
    assert len(events) == before + 2
    assert [(e["event_type"], e["reason"], e["outcome"]) for e in events[:2]] == [
        ("login_failed", "account_locked", "denied")] * 2

    with store.transaction() as connection:
        connection.execute("UPDATE operator_identities SET disabled=1 WHERE username='soc-admin'")
    with pytest.raises(OperatorAuthError) as disabled:
        svc.authenticate("soc-admin", "Strong-Operator-Pass!2026")
    assert disabled.value.code == "account_disabled"
    latest = svc.list_audit_events(limit=1)[0]
    assert (latest["event_type"], latest["reason"], latest["outcome"]) == (
        "login_failed", "account_disabled", "denied")
