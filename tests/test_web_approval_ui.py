"""Tests for R5.1 / #24 web approval UI, step-up enforcement, and read-only GET contracts."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess

import pytest

import dashboard
from approval_service import ApprovalService
from investigation_service import InvestigationService, build_evidence_snapshot
from operator_auth import OperatorAuthService, hash_operator_password
from remediation_actions import ActionRegistry
from remediation_planner import (
    AssetInventory,
    ProtectedNetworkPolicy,
    RemediationPlanner,
    TargetAsset,
)
from remediation_store import ApprovalError, RemediationStore


WEB_DIR = Path(__file__).resolve().parents[1] / "ai_module" / "web"
APPROVALS_HTML = WEB_DIR / "approvals.html"
APPROVALS_JS = WEB_DIR / "approvals.js"
INDEX_HTML = WEB_DIR / "index.html"
STYLES_CSS = WEB_DIR / "styles.css"


def _make_evidence(monkeypatch, *, now, agent_id="001", request_id="req-web-1", source_ip="203.0.113.50"):
    cfg = {
        "wazuh_indexer": {
            "host": "192.0.2.10",
            "port": 9200,
            "protocol": "https",
            "user": "reader",
            "password": "CHANGE_ME",
            "verify_ssl": False,
        }
    }
    inv = InvestigationService(cfg, now_fn=lambda: now)
    req = inv.create_request(
        agent_id=agent_id,
        start_utc=now - timedelta(hours=1),
        end_utc=now,
        allowed_source_ips=[source_ip],
        allowed_usernames=["alice"],
        retention_earliest_utc=now - timedelta(days=35),
        request_id=request_id,
    )

    def fake_indexer_json(_req_fn, _cfg, _path, **_kwargs):
        return {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [{
                    "_index": "wazuh-alerts-4.x-2026.12.12",
                    "_id": f"doc-{request_id}",
                    "_source": {
                        "timestamp": "2026-12-12T09:50:00Z",
                        "rule": {"id": "5760", "level": 10, "description": "sshd brute force"},
                        "agent": {"id": agent_id, "name": "victim-ubuntu"},
                        "data": {"srcip": source_ip, "dstuser": "alice"},
                        "full_log": "Failed password for alice from 203.0.113.50",
                    },
                }],
            },
        }

    with monkeypatch.context() as mp:
        mp.setattr("investigation_service._indexer_json", fake_indexer_json)
        inv.execute_tool(req, "query_ssh_failures", {"source_ip": source_ip, "username": "alice"})
    return build_evidence_snapshot(req)


def _create_approval_app(tmp_path, *, clock=None, remediation_enabled=True):
    now_fn = clock or (lambda: datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc))
    cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 5},
        "wazuh_indexer": {
            "host": "192.0.2.10",
            "port": 9200,
            "protocol": "https",
            "user": "reader",
            "password": "CHANGE_ME",
            "verify_ssl": False,
        },
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "notifications": {
            "telegram": {"env_file": "telegram.test-missing.env"},
            "gmail": {"env_file": "gmail.test-missing.env"},
        },
        "dashboard": {
            "host": "127.0.0.1",
            "port": 8765,
            "database_path": str(tmp_path / "dashboard.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
            "max_pending_jobs": 5,
            "max_job_history": 50,
        },
        "operator_auth": {
            "enabled": True,
            "session_ttl_seconds": 3600,
            "reauth_window_seconds": 300,
            "max_failed_logins": 5,
            "lockout_seconds": 300,
            "bootstrap_operator": {
                "operator_id": "op-approver-1",
                "username": "soc-approver-1",
                "role": "approver",
                "password_hash": hash_operator_password("Approver1-Pass!2026"),
            },
        },
        "remediation": {
            "enabled": remediation_enabled,
            "inventory": [{
                "asset_id": "asset-001",
                "agent_id": "001",
                "hostname": "victim-ubuntu",
                "ip_address": "198.51.100.20",
                "inventory_revision": "rev-1",
            }],
            "protected_ips": ["192.0.2.1"],
        },
    }
    app = dashboard.create_app(cfg=cfg, start_runtime=False)
    store = app.config["DASHBOARD_STORE"]
    auth = OperatorAuthService(store, cfg, clock=now_fn)
    auth.bootstrap_operator(
        operator_id="op-viewer-1",
        username="soc-viewer-1",
        password_hash=hash_operator_password("Viewer1-Pass!2026"),
        role="viewer",
    )
    auth.bootstrap_operator(
        operator_id="op-reviewer-1",
        username="soc-reviewer-1",
        password_hash=hash_operator_password("Reviewer1-Pass!2026"),
        role="reviewer",
    )
    auth.bootstrap_operator(
        operator_id="op-approver-2",
        username="soc-approver-2",
        password_hash=hash_operator_password("Approver2-Pass!2026"),
        role="approver",
    )
    rem_store = RemediationStore(store)
    planner = app.config["REMEDIATION_PLANNER"]
    planner._clock = now_fn
    approval_svc = ApprovalService(rem_store, auth, planner, ActionRegistry(), clock=now_fn)
    app.config["OPERATOR_AUTH_SERVICE"] = auth
    app.config["REMEDIATION_STORE"] = rem_store
    app.config["APPROVAL_SERVICE"] = approval_svc
    return app


def _login_client(app, username, password, *, reauth=False):
    client = app.test_client()
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    csrf = resp.get_json()["csrf_token"]
    if reauth:
        reauth_resp = client.post(
            "/api/auth/reauth",
            json={"password": password},
            headers={"X-CSRF-Token": csrf},
        )
        assert reauth_resp.status_code == 200
        csrf = reauth_resp.get_json()["csrf_token"]
    return client, csrf


def test_approvals_page_and_get_apis_are_readonly_and_never_consume_challenge(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-ro-1")

    client, csrf = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=True)

    # Static GET /approvals page: 200, no-store, CSP, zero plan/challenge leaks
    page = client.get("/approvals")
    assert page.status_code == 200
    assert page.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert "Phê duyệt Remediation" in page.get_data(as_text=True)

    # Submit v1 then v2 (superseding v1) so version_diff is populated
    p1 = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-ro-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 180}}],
            "evidence_snapshot": snapshot,
            "plan_version": 1,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert p1.status_code == 201
    p2 = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-ro-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}],
            "evidence_snapshot": snapshot,
            "plan_version": 2,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert p2.status_code == 201
    plan2 = p2.get_json()["plan"]
    plan2_id = plan2["plan_id"]

    # Step 1 review creates active challenge
    rev = client.post(
        f"/api/remediation/plans/{plan2_id}/review",
        json={},
        headers={"X-CSRF-Token": csrf},
    )
    assert rev.status_code == 200
    challenge_token = rev.get_json()["challenge_token"]

    # Repeated GETs must NEVER consume challenge, alter status, or expose secret challenge_token/sha256
    for _ in range(3):
        get_res = client.get(f"/api/remediation/plans/{plan2_id}")
        assert get_res.status_code == 200
        body = get_res.get_json()
        raw = json.dumps(body)
        assert challenge_token not in raw
        assert "challenge_sha256" not in raw
        view = body["plan"]
        assert view["status"] == "awaiting_confirmation"
        assert view["active_challenge"]["present"] is True
        assert view["active_challenge"]["matches_current_session"] is True
        assert view["version_diff"]["previous_plan_version"] == 1
        assert any(c["field"] == "steps" for c in view["version_diff"]["changes"])
        assert len(view["effects"]) == 1
        assert view["effects"][0]["action_id"] == "block_source_ip_temporary"
        assert view["rollback"]["steps"][0]["rollback"]["action_id"] == "unblock_source_ip_temporary"
        assert view["missing_evidence"] == []
        assert len(view["reapproval_conditions"]["vi"]) >= 3
        assert len(view["reapproval_conditions"]["en"]) >= 3
        assert view["allowed_actions"]["can_confirm"] is True

    assert app.config["REMEDIATION_STORE"].list_executions(plan_id=plan2_id) == []


def test_mutations_require_auth_role_and_csrf(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-rbac-1")

    approver_client, approver_csrf = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=True)
    plan = approver_client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-rbac-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": approver_csrf},
    ).get_json()["plan"]
    plan_id = plan["plan_id"]

    # Unauthenticated client blocked on all remediation APIs
    anon = app.test_client()
    assert anon.get("/api/remediation/plans").status_code == 401
    assert anon.post(f"/api/remediation/plans/{plan_id}/review", json={}).status_code == 401

    # Viewer cannot review/confirm/reject/revoke/kill-switch
    viewer_client, viewer_csrf = _login_client(app, "soc-viewer-1", "Viewer1-Pass!2026")
    assert viewer_client.get(f"/api/remediation/plans/{plan_id}").status_code == 200
    assert viewer_client.post(
        f"/api/remediation/plans/{plan_id}/review", json={}, headers={"X-CSRF-Token": viewer_csrf},
    ).status_code == 403
    assert viewer_client.post(
        "/api/remediation/kill-switch", json={"active": True}, headers={"X-CSRF-Token": viewer_csrf},
    ).status_code == 403

    # Reviewer can review, but cannot confirm or toggle kill-switch
    reviewer_client, reviewer_csrf = _login_client(app, "soc-reviewer-1", "Reviewer1-Pass!2026", reauth=True)
    rev = reviewer_client.post(
        f"/api/remediation/plans/{plan_id}/review", json={}, headers={"X-CSRF-Token": reviewer_csrf},
    )
    assert rev.status_code == 200
    assert reviewer_client.post(
        f"/api/remediation/plans/{plan_id}/confirm",
        json={"expected_plan_sha256": plan["plan_sha256"], "challenge_token": rev.get_json()["challenge_token"]},
        headers={"X-CSRF-Token": reviewer_csrf},
    ).status_code == 403
    assert reviewer_client.post(
        "/api/remediation/kill-switch", json={"active": True}, headers={"X-CSRF-Token": reviewer_csrf},
    ).status_code == 403

    # Missing or invalid CSRF on mutations rejected with 403 csrf_invalid
    no_csrf = approver_client.post(f"/api/remediation/plans/{plan_id}/reject", json={"reason": "test"})
    assert no_csrf.status_code == 403
    assert no_csrf.get_json()["code"] == "csrf_invalid"

    bad_csrf = approver_client.post(
        "/api/remediation/kill-switch",
        json={"active": True},
        headers={"X-CSRF-Token": "wrong-csrf-token"},
    )
    assert bad_csrf.status_code == 403
    assert bad_csrf.get_json()["code"] == "csrf_invalid"
    assert app.config["REMEDIATION_STORE"].list_executions(plan_id=plan_id) == []


def test_direct_confirm_stale_plan_expired_session_revoke_all_and_wrong_operator_blocked(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-sec-1")

    c1, csrf1 = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=True)
    c2, csrf2 = _login_client(app, "soc-approver-2", "Approver2-Pass!2026", reauth=True)

    p1 = c1.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-sec-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 120}}],
            "evidence_snapshot": snapshot,
            "plan_version": 1,
        },
        headers={"X-CSRF-Token": csrf1},
    ).get_json()["plan"]

    # 1. Direct confirm skipping review -> 409 invalid_state
    direct = c1.post(
        f"/api/remediation/plans/{p1['plan_id']}/confirm",
        json={"expected_plan_sha256": p1["plan_sha256"], "challenge_token": "forged"},
        headers={"X-CSRF-Token": csrf1},
    )
    assert direct.status_code == 409
    assert direct.get_json()["code"] == "invalid_state"

    # 2. Client passing forged step_up / risk_level fields -> 422 rejected
    forged_payload = c1.post(
        f"/api/remediation/plans/{p1['plan_id']}/confirm",
        json={"expected_plan_sha256": p1["plan_sha256"], "challenge_token": "x", "step_up": True},
        headers={"X-CSRF-Token": csrf1},
    )
    assert forged_payload.status_code == 422

    # 3. Review p1, then wrong approver (approver-2) tries to confirm -> 403 challenge_actor_mismatch
    rev1 = c1.post(f"/api/remediation/plans/{p1['plan_id']}/review", json={}, headers={"X-CSRF-Token": csrf1}).get_json()
    wrong_actor = c2.post(
        f"/api/remediation/plans/{p1['plan_id']}/confirm",
        json={"expected_plan_sha256": p1["plan_sha256"], "challenge_token": rev1["challenge_token"]},
        headers={"X-CSRF-Token": csrf2},
    )
    assert wrong_actor.status_code == 403
    assert wrong_actor.get_json()["code"] == "challenge_actor_mismatch"

    # 4. Revoke-all invalidates session & challenge; even after re-login old challenge cannot confirm
    rev_all = c1.post("/api/auth/revoke-all", json={"confirm": True}, headers={"X-CSRF-Token": csrf1})
    assert rev_all.status_code == 200
    assert c1.get("/api/remediation/plans").status_code == 401

    c1_new, csrf1_new = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=True)
    replay_revoked = c1_new.post(
        f"/api/remediation/plans/{p1['plan_id']}/confirm",
        json={"expected_plan_sha256": p1["plan_sha256"], "challenge_token": rev1["challenge_token"]},
        headers={"X-CSRF-Token": csrf1_new},
    )
    assert replay_revoked.status_code == 409
    assert replay_revoked.get_json()["code"] == "challenge_consumed"

    # 5. Submit v2 (superseding v1) -> stale hash/plan rejected
    p2 = c1_new.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-sec-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}],
            "evidence_snapshot": snapshot,
            "plan_version": 2,
        },
        headers={"X-CSRF-Token": csrf1_new},
    ).get_json()["plan"]
    rev2 = c1_new.post(f"/api/remediation/plans/{p2['plan_id']}/review", json={}, headers={"X-CSRF-Token": csrf1_new}).get_json()

    stale_hash = c1_new.post(
        f"/api/remediation/plans/{p2['plan_id']}/confirm",
        json={"expected_plan_sha256": p1["plan_sha256"], "challenge_token": rev2["challenge_token"]},
        headers={"X-CSRF-Token": csrf1_new},
    )
    assert stale_hash.status_code == 409
    assert stale_hash.get_json()["code"] == "plan_hash_mismatch"

    # 6. Session expired -> 401 session_expired
    now[0] += timedelta(seconds=3601)
    expired_req = c1_new.post(
        f"/api/remediation/plans/{p2['plan_id']}/confirm",
        json={"expected_plan_sha256": p2["plan_sha256"], "challenge_token": rev2["challenge_token"]},
        headers={"X-CSRF-Token": csrf1_new},
    )
    assert expired_req.status_code == 401
    assert expired_req.get_json()["code"] == "session_expired"
    assert app.config["REMEDIATION_STORE"].list_executions() == []


def test_step_up_reauth_enforcement_channel_downgrade_and_risk_escalation(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-step-1")

    # Login WITHOUT reauth first
    client, csrf = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=False)
    st_no_reauth = client.get("/api/auth/status").get_json()
    assert st_no_reauth["reauth_satisfied"] is False
    assert st_no_reauth["reauth_expires_at"] is None
    assert st_no_reauth["reauth_window_seconds"] == 300
    plan = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-step-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": csrf},
    ).get_json()["plan"]
    plan_id = plan["plan_id"]

    rev = client.post(f"/api/remediation/plans/{plan_id}/review", json={}, headers={"X-CSRF-Token": csrf}).get_json()
    challenge_token = rev["challenge_token"]

    # Confirm without step-up reauth fails closed
    no_reauth = client.post(
        f"/api/remediation/plans/{plan_id}/confirm",
        json={"expected_plan_sha256": plan["plan_sha256"], "challenge_token": challenge_token},
        headers={"X-CSRF-Token": csrf},
    )
    assert no_reauth.status_code == 403
    assert no_reauth.get_json()["code"] == "step_up_required"

    # Perform step-up reauth (rotates session & migrates active challenge session_id)
    reauth_res = client.post(
        "/api/auth/reauth",
        json={"password": "Approver1-Pass!2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert reauth_res.status_code == 200
    csrf_reauth = reauth_res.get_json()["csrf_token"]
    st_fresh = client.get("/api/auth/status").get_json()
    assert st_fresh["reauth_satisfied"] is True
    assert st_fresh["reauth_expires_at"] == "2026-12-12T10:05:00.000Z"

    # Weaker channel cannot confirm a step-up action
    auth_svc = app.config["OPERATOR_AUTH_SERVICE"]
    approval_svc = app.config["APPROVAL_SERVICE"]
    cookie = client.get_cookie(auth_svc.cookie_name)
    assert cookie is not None
    reauth_ctx = auth_svc.verify_session(cookie.value)
    with pytest.raises(ApprovalError) as weak_ch:
        approval_svc.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256=plan["plan_sha256"],
            challenge_token=challenge_token,
            session_ctx=reauth_ctx,
            channel="telegram",
        )
    assert weak_ch.value.code == "step_up_channel_required"

    # Simulate risk escalation to 'high' on server -> fail-closed step_up_unsupported
    with app.config["DASHBOARD_STORE"].transaction() as conn:
        conn.execute("UPDATE remediation_plans SET risk_level='high' WHERE plan_id=?", (plan_id,))
    high_res = client.post(
        f"/api/remediation/plans/{plan_id}/confirm",
        json={"expected_plan_sha256": plan["plan_sha256"], "challenge_token": challenge_token},
        headers={"X-CSRF-Token": csrf_reauth},
    )
    assert high_res.status_code == 403
    assert high_res.get_json()["code"] == "step_up_unsupported"

    # Restore risk_level to 'medium' and let step-up window expire (>300s) -> step_up_required
    with app.config["DASHBOARD_STORE"].transaction() as conn:
        conn.execute("UPDATE remediation_plans SET risk_level='medium' WHERE plan_id=?", (plan_id,))
    now[0] += timedelta(seconds=301)
    st_expired = client.get("/api/auth/status").get_json()
    assert st_expired["reauth_satisfied"] is False
    assert st_expired["reauth_expires_at"] == "2026-12-12T10:05:00.000Z"
    stale_reauth = client.post(
        f"/api/remediation/plans/{plan_id}/confirm",
        json={"expected_plan_sha256": plan["plan_sha256"], "challenge_token": challenge_token},
        headers={"X-CSRF-Token": csrf_reauth},
    )
    assert stale_reauth.status_code == 403
    assert stale_reauth.get_json()["code"] == "step_up_required"

    # Fresh reauth then confirm over web_host succeeds with 1 fake_dry_run execution
    reauth2 = client.post(
        "/api/auth/reauth",
        json={"password": "Approver1-Pass!2026"},
        headers={"X-CSRF-Token": csrf_reauth},
    )
    assert reauth2.status_code == 200
    csrf_fresh = reauth2.get_json()["csrf_token"]
    ok = client.post(
        f"/api/remediation/plans/{plan_id}/confirm",
        json={"expected_plan_sha256": plan["plan_sha256"], "challenge_token": challenge_token},
        headers={"X-CSRF-Token": csrf_fresh},
    )
    assert ok.status_code == 200
    assert ok.get_json()["execution_mode"] == "fake_dry_run"
    assert len(app.config["REMEDIATION_STORE"].list_executions(plan_id=plan_id)) == 1


def test_web_approval_static_ui_contract_accessibility_vi_en_and_no_innerhtml():
    html = APPROVALS_HTML.read_text(encoding="utf-8")
    js = APPROVALS_JS.read_text(encoding="utf-8")
    index_html = INDEX_HTML.read_text(encoding="utf-8")
    css = STYLES_CSS.read_text(encoding="utf-8")

    # Zero innerHTML & zero mojibake
    assert "innerHTML" not in js
    assert "innerHTML" not in html
    for marker in ("\u00c3", "\u00c2", "\u00c4", "\ufffd"):
        assert marker not in js
        assert marker not in html

    # Link from main dashboard to /approvals without breaking ?v= consistency
    assert 'href="/approvals"' in index_html

    # Required UI elements, ARIA semantics & VI/EN bilingual markers
    for element_id in (
        "approval-lang", "approval-theme", "login-form", "reauth-form",
        "btn-logout", "btn-revoke-all", "btn-kill-switch-on", "btn-kill-switch-off",
        "btn-reconcile-recovery", "plans-table-body", "plan-detail-panel",
        "detail-version-diff", "detail-effects", "detail-rollback",
        "detail-missing-evidence", "detail-reapproval-conditions",
        "btn-plan-review", "btn-plan-confirm", "btn-plan-reject", "btn-plan-revoke",
        "access-requests-body", "tool-grants-body", "executions-body", "events-body",
    ):
        assert f'id="{element_id}"' in html

    assert 'role="alert"' in html
    assert 'aria-live="assertive"' in html
    assert 'aria-live="polite"' in html
    assert '<label for="login-username">' in html
    assert '<label for="reauth-password">' in html

    # Bilingual VI/EN & security invariants in JS
    assert "vi:" in js and "en:" in js
    assert "X-CSRF-Token" in js
    assert "credentials: 'same-origin'" in js
    assert "cache: 'no-store'" in js
    assert "localStorage.setItem('csrf" not in js
    assert "localStorage.setItem('challenge" not in js
    assert ".approval-step-grid { grid-template-columns: 1fr; }" in css
    # Mobile (390px) header must wrap instead of overflowing horizontally
    assert ".approval-page header { height: auto; min-height: 64px; flex-wrap: wrap;" in css
    assert ".approval-page .header-tools { flex: 1 1 100%; flex-wrap: wrap;" in css

    # Verify step-up expiry uses computed expiry rather than raw reauth_at timestamp
    assert "${t('stepUpFresh')} (${state.operator.reauth_at})" not in js
    assert "state.reauthExpiresAt" in js

    # Verify every table header th-* and detail dt-plan-* id in approvals.html is mapped in applyStaticI18n
    import re
    for id_match in re.findall(r'id="((?:th|dt-plan)-[a-z0-9-]+)"', html):
        assert f"'{id_match}'" in js, f"Missing i18n mapping for #{id_match} in approvals.js"

    # Verify JS syntax with node --check when available
    node_bin = shutil.which("node")
    if node_bin:
        res = subprocess.run([node_bin, "--check", str(APPROVALS_JS)], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr


def test_duplicate_plan_version_returns_409_conflict_not_500(tmp_path, monkeypatch):
    """#48: POST /api/remediation/plans reusing (request_id, plan_version) → 409 plan_version_conflict."""
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-dup-api")
    client, csrf = _login_client(app, "soc-approver-1", "Approver1-Pass!2026", reauth=True)

    def submit(source_ip):
        return client.post(
            "/api/remediation/plans",
            json={
                "request_id": "req-dup-api",
                "target_agent_id": "001",
                "expected_inventory_revision": "rev-1",
                "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": source_ip}}],
                "evidence_snapshot": snapshot,
                "plan_version": 1,
            },
            headers={"X-CSRF-Token": csrf},
        )

    first = submit("203.0.113.50")
    assert first.status_code == 201
    first_plan = first.get_json()["plan"]

    now[0] += timedelta(seconds=3)
    dup = submit("203.0.113.51")
    assert dup.status_code == 409
    body = dup.get_json()
    assert body["code"] == "plan_version_conflict"
    assert first_plan["plan_id"] in body["error"]

    plans = client.get("/api/remediation/plans?request_id=req-dup-api").get_json()["plans"]
    assert [(p["plan_id"], p["status"]) for p in plans] == [(first_plan["plan_id"], "awaiting_review")]


def test_plan_view_and_card_expose_evidence_refs_for_the_approver(tmp_path, monkeypatch):
    """#65 L14 (RUN-04): the approval card must show which verified evidence authorizes the plan
    (snapshot SHA-256 + receipt refs), not only a "no gaps" note."""
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    app = _create_approval_app(tmp_path, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-evref-1")
    client, csrf = _login_client(app, "soc-approver-1", "Approver1-Pass!2026")
    created = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-evref-1",
            "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 180}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 201
    plan_id = created.get_json()["plan"]["plan_id"]

    view = client.get(f"/api/remediation/plans/{plan_id}").get_json()["plan"]
    evidence = view["evidence"]
    assert evidence["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert [r["receipt_id"] for r in evidence["refs"]] == sorted(snapshot["receipt_ids"])
    for ref in evidence["refs"]:
        assert ref["tool_id"] == "query_ssh_failures"
        assert len(ref["receipt_sha256"]) == 64
        assert set(ref) == {"receipt_id", "receipt_sha256", "tool_id", "tool_version"}

    html = APPROVALS_HTML.read_text(encoding="utf-8")
    js = APPROVALS_JS.read_text(encoding="utf-8")
    assert 'id="detail-evidence-refs"' in html
    assert "$('detail-evidence-refs')" in js
    assert "plan.evidence" in js
    assert js.count("evidenceRefsTitle:") == 2  # vi + en
    assert js.count("evidenceSnapshotLabel:") == 2
