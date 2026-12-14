from datetime import datetime, timedelta, timezone
import json

import pytest

import dashboard
from approval_service import ApprovalService, FakeRemediationExecutor
from dashboard_store import DashboardStore
from investigation_service import InvestigationService, build_evidence_snapshot
from operator_auth import OperatorAuthError, OperatorAuthService, hash_operator_password
from remediation_actions import ActionRegistry
from remediation_planner import (
    AssetInventory,
    ProtectedNetworkPolicy,
    RemediationPlanner,
    TargetAsset,
)
from remediation_store import ApprovalError, RemediationStore
from siem_mcp import SiemMcpServer


def _indexer_cfg():
    return {
        "wazuh_indexer": {
            "host": "192.0.2.10",
            "port": 9200,
            "protocol": "https",
            "user": "readonly_user",
            "password": "CHANGE_ME",
            "verify_ssl": False,
        }
    }


def _make_evidence(monkeypatch, *, now, agent_id="001", request_id="req-r2-1", source_ip="203.0.113.50"):
    inv = InvestigationService(_indexer_cfg(), now_fn=lambda: now)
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
                    "_index": "wazuh-alerts-4.x-2026.12.11",
                    "_id": f"doc-{request_id}",
                    "_source": {
                        "timestamp": "2026-12-11T09:50:00Z",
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
    return inv, req, build_evidence_snapshot(req)


def _setup_env(tmp_path, *, clock=None):
    now = clock or (lambda: datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc))
    store = DashboardStore(tmp_path / "dashboard.db")
    cfg = {
        "operator_auth": {
            "enabled": True,
            "session_ttl_seconds": 3600,
            "reauth_window_seconds": 300,
        }
    }
    auth = OperatorAuthService(store, cfg, clock=now)
    auth.bootstrap_operator(
        operator_id="op-reviewer",
        username="soc-reviewer",
        password_hash=hash_operator_password("Reviewer-Strong-Pass!1"),
        role="reviewer",
    )
    auth.bootstrap_operator(
        operator_id="op-approver",
        username="soc-approver",
        password_hash=hash_operator_password("Approver-Strong-Pass!1"),
        role="approver",
    )
    inventory = AssetInventory([
        TargetAsset(
            asset_id="asset-001",
            agent_id="001",
            hostname="victim-ubuntu",
            ip_address="198.51.100.20",
            os_family="linux",
            inventory_revision="rev-1",
        )
    ])
    net_policy = ProtectedNetworkPolicy(protected_ips=["192.0.2.10", "192.0.2.1"])
    registry = ActionRegistry()
    planner = RemediationPlanner(inventory, net_policy, registry, clock=now)
    rem_store = RemediationStore(store)
    approval = ApprovalService(rem_store, auth, planner, registry, clock=now)
    executor = FakeRemediationExecutor(
        rem_store, registry, auth.create_worker_identity("fake-worker-1"), clock=now,
    )
    return store, auth, planner, rem_store, approval, executor


def test_two_step_approval_lifecycle_and_negative_dispatch_gates(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, executor = _setup_env(tmp_path, clock=lambda: now[0])
    _, _, snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-r2-1")

    rev_tok, rev_ctx = auth.authenticate("soc-reviewer", "Reviewer-Strong-Pass!1")
    app_tok, app_ctx = auth.authenticate("soc-approver", "Approver-Strong-Pass!1")

    bundle = planner.build_plan(
        request_id="req-r2-1",
        target_agent_id="001",
        expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}],
        evidence_snapshot=snapshot,
    )
    submitted = approval.submit_plan(bundle, rev_ctx)
    plan_id = submitted["plan_id"]
    assert submitted["status"] == "awaiting_review"
    assert rem_store.list_executions(plan_id=plan_id) == []

    # Out-of-order confirm before review -> 0 dispatch (separate reauth session so app_ctx stays valid)
    app_tok_early, _ = auth.authenticate("soc-approver", "Approver-Strong-Pass!1")
    _, app_reauth_early = auth.reauthenticate(app_tok_early, "Approver-Strong-Pass!1")
    with pytest.raises(ApprovalError) as early_exc:
        approval.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256=submitted["plan_sha256"],
            challenge_token="not-issued",
            session_ctx=app_reauth_early,
        )
    assert early_exc.value.code == "invalid_state"
    assert rem_store.list_executions(plan_id=plan_id) == []

    # Step 1: approver reviews plan and receives one-time challenge (0 executions yet)
    rev_out = approval.review_plan(plan_id, app_ctx)
    assert rev_out["status"] == "awaiting_confirmation"
    assert rem_store.list_executions(plan_id=plan_id) == []

    # Step 2 blocked without step-up reauth for medium-risk block action
    with pytest.raises(OperatorAuthError) as step_exc:
        approval.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256=submitted["plan_sha256"],
            challenge_token=rev_out["challenge_token"],
            session_ctx=app_ctx,
        )
    assert step_exc.value.code == "step_up_required"

    # After step-up reauth (same operator_id + role_version), confirm works!
    _, app_reauth = auth.reauthenticate(app_tok, "Approver-Strong-Pass!1")
    # Reviewer cannot steal approver's challenge
    with pytest.raises(OperatorAuthError) as wrong_role:
        approval.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256=submitted["plan_sha256"],
            challenge_token=rev_out["challenge_token"],
            session_ctx=rev_ctx,
        )
    assert wrong_role.value.code == "forbidden_role"

    # Hash mismatch rejected
    with pytest.raises(ApprovalError) as hash_exc:
        approval.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256="0" * 64,
            challenge_token=rev_out["challenge_token"],
            session_ctx=app_reauth,
        )
    assert hash_exc.value.code == "plan_hash_mismatch"
    assert rem_store.list_executions(plan_id=plan_id) == []

    # Valid confirm atomically creates 1 execution + 1 bound write grant
    confirmed = approval.confirm_plan(
        plan_id=plan_id,
        expected_plan_sha256=submitted["plan_sha256"],
        challenge_token=rev_out["challenge_token"],
        session_ctx=app_reauth,
        channel="web_host",
        channel_event_id="web-evt-1",
    )
    exec_id = confirmed["execution_id"]
    assert confirmed["execution_mode"] == "fake_dry_run"
    assert len(rem_store.list_executions(plan_id=plan_id)) == 1

    # Replay same channel_event_id returns same execution cleanly without duplicate
    replay_same = approval.confirm_plan(
        plan_id=plan_id,
        expected_plan_sha256=submitted["plan_sha256"],
        challenge_token=rev_out["challenge_token"],
        session_ctx=app_reauth,
        channel="web_host",
        channel_event_id="web-evt-1",
    )
    assert replay_same["idempotent_replay"] is True
    assert replay_same["execution_id"] == exec_id

    # Replay challenge with new event_id fails closed
    with pytest.raises(ApprovalError):
        approval.confirm_plan(
            plan_id=plan_id,
            expected_plan_sha256=submitted["plan_sha256"],
            challenge_token=rev_out["challenge_token"],
            session_ctx=app_reauth,
            channel="telegram",
            channel_event_id="tg-evt-99",
        )
    assert len(rem_store.list_executions(plan_id=plan_id)) == 1

    # Fake worker executes exactly once with dry-run marker
    executed = executor.claim_and_execute(exec_id)
    assert executed["status"] == "succeeded"
    assert executed["result"]["execution_mode"] == "fake_dry_run"
    assert executed["result"]["simulated"] is True
    assert len(executor.invocations) == 1

    # Even after kill switch / write grant revoke, cleanup of owned resource STILL works!
    approval.activate_kill_switch(app_reauth, reason="incident_pause")
    cleaned = executor.run_cleanup(exec_id)
    assert cleaned["cleanup_status"] == "completed"
    assert len(executor.cleanup_invocations) == 1


def test_reject_revoke_supersede_clock_anomaly_and_role_downgrade_zero_dispatch(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, _ = _setup_env(tmp_path, clock=lambda: now[0])
    _, _, snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-neg-1")

    _, app_ctx = auth.authenticate("soc-approver", "Approver-Strong-Pass!1")
    _, app_reauth = auth.reauthenticate(
        auth.authenticate("soc-approver", "Approver-Strong-Pass!1")[0],
        "Approver-Strong-Pass!1",
    )

    b1 = planner.build_plan(
        request_id="req-neg-1", target_agent_id="001", expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
        evidence_snapshot=snapshot, plan_version=1,
    )
    approval.submit_plan(b1, app_reauth)
    r1 = approval.review_plan(b1["plan_id"], app_reauth)

    # Submitting v2 supersedes v1 and invalidates v1's challenge
    b2 = planner.build_plan(
        request_id="req-neg-1", target_agent_id="001", expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.51"}}],
        evidence_snapshot=snapshot, plan_version=2,
    )
    approval.submit_plan(b2, app_reauth)
    assert rem_store.get_plan(b1["plan_id"])["status"] == "superseded"
    with pytest.raises(ApprovalError):
        approval.confirm_plan(
            plan_id=b1["plan_id"],
            expected_plan_sha256=b1["plan_sha256"],
            challenge_token=r1["challenge_token"],
            session_ctx=app_reauth,
        )

    # Reject stops confirm
    r2 = approval.review_plan(b2["plan_id"], app_reauth)
    approval.reject_plan(b2["plan_id"], app_reauth, reason="false_positive")
    with pytest.raises(ApprovalError):
        approval.confirm_plan(
            plan_id=b2["plan_id"],
            expected_plan_sha256=b2["plan_sha256"],
            challenge_token=r2["challenge_token"],
            session_ctx=app_reauth,
        )

    # Backward clock jump > 5s is caught as clock_anomaly
    b3 = planner.build_plan(
        request_id="req-neg-1", target_agent_id="001", expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.52"}}],
        evidence_snapshot=snapshot, plan_version=3,
    )
    approval.submit_plan(b3, app_reauth)
    r3 = approval.review_plan(b3["plan_id"], app_reauth)
    now[0] -= timedelta(minutes=2)
    with pytest.raises(ApprovalError) as clk_exc:
        approval.confirm_plan(
            plan_id=b3["plan_id"],
            expected_plan_sha256=b3["plan_sha256"],
            challenge_token=r3["challenge_token"],
            session_ctx=app_reauth,
        )
    assert clk_exc.value.code == "clock_anomaly"

    # Forward clock back, then downgrade approver to viewer -> confirmation blocked with 0 executions
    now[0] += timedelta(minutes=2)
    auth.update_operator_role("op-approver", "viewer", actor_id="host_cli")
    with pytest.raises(OperatorAuthError) as down_exc:
        approval.confirm_plan(
            plan_id=b3["plan_id"],
            expected_plan_sha256=b3["plan_sha256"],
            challenge_token=r3["challenge_token"],
            session_ctx=app_reauth,
        )
    assert down_exc.value.code == "role_changed"
    assert rem_store.list_executions() == []


def test_dynamic_grants_and_mcp_r2_workflow_without_write_bypass(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, _ = _setup_env(tmp_path, clock=lambda: now[0])
    inv, req, _ = _make_evidence(monkeypatch, now=now[0], request_id="req-mcp-r2")

    _, rev_ctx = auth.authenticate("soc-reviewer", "Reviewer-Strong-Pass!1")
    app_tok, app_ctx = auth.authenticate("soc-approver", "Approver-Strong-Pass!1")
    _, app_reauth = auth.reauthenticate(app_tok, "Approver-Strong-Pass!1")
    binding = auth.create_mcp_binding(rev_ctx, "req-mcp-r2")

    mcp = SiemMcpServer(
        inv,
        req,
        dynamic_grants_enabled=True,
        caller_binding=binding,
        approval_service=approval,
        planner=planner,
        submitter_session=rev_ctx,
    )

    # Unknown tool & grant-only write bypass are blocked
    unk = mcp.handle_message({
        "jsonrpc": "2.0", "id": "1", "method": "tools/call",
        "params": {"name": "request_tool_access", "arguments": {"tool_id": "nmap_scan", "reason": "need scan"}},
    })["result"]["structuredContent"]
    assert unk["error_code"] == "needs_tool_development"

    write_req = mcp.handle_message({
        "jsonrpc": "2.0", "id": "2", "method": "tools/call",
        "params": {"name": "request_tool_access", "arguments": {"tool_id": "block_source_ip_temporary", "reason": "block"}},
    })["result"]["structuredContent"]
    assert write_req["error_code"] == "needs_plan"

    # Request read tool access -> pending -> reviewer denies once -> repeated denial deduplicated
    req_resp = mcp.handle_message({
        "jsonrpc": "2.0", "id": "3", "method": "tools/call",
        "params": {"name": "request_tool_access", "arguments": {"tool_id": "query_ssh_successes", "reason": "check 30d"}},
    })["result"]["structuredContent"]
    assert req_resp["status"] == "pending"
    approval.decide_tool_access(
        access_request_id=req_resp["access_request_id"],
        decision="deny",
        session_ctx=rev_ctx,
        reason="insufficient_justification",
    )
    repeat_denied = approval.request_tool_access(
        binding=binding,
        tool_id="query_ssh_successes",
        scope=req.scope.to_dict(),
        reason="retry denial",
        evidence_refs=[],
        idempotency_key="retry-different-idem",
    )
    assert repeat_denied["status"] == "denied"
    assert repeat_denied["deduplicated_denial"] is True

    # New read tool request -> granted (max_uses=1) -> outbox contains zero secrets -> works once then exhausts
    req2 = approval.request_tool_access(
        binding=binding,
        tool_id="query_ssh_failures",
        scope=req.scope.to_dict(),
        reason="refresh count",
        evidence_refs=[],
    )
    granted = approval.decide_tool_access(
        access_request_id=req2["access_request_id"],
        decision="grant",
        session_ctx=rev_ctx,
        max_uses=1,
        ttl_seconds=300,
    )
    grant_id = granted["grant"]["grant_id"]
    outbox_json = json.dumps(rem_store.list_outbox_events(request_id="req-mcp-r2"))
    assert "Strong-Pass" not in outbox_json
    assert grant_id in outbox_json

    def fake_indexer_json(_req_fn, _cfg, _path, **_kwargs):
        return {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
        }

    with monkeypatch.context() as mp:
        mp.setattr("investigation_service._indexer_json", fake_indexer_json)
        first_call = mcp.handle_message({
            "jsonrpc": "2.0", "id": "4", "method": "tools/call",
            "params": {"name": "query_ssh_failures", "arguments": {"grant_id": grant_id, "source_ip": "203.0.113.50"}},
        })["result"]
        assert first_call["isError"] is False

        second_call = mcp.handle_message({
            "jsonrpc": "2.0", "id": "5", "method": "tools/call",
            "params": {"name": "query_ssh_failures", "arguments": {"grant_id": grant_id, "source_ip": "203.0.113.50"}},
        })["result"]
        assert second_call["isError"] is True
        assert second_call["structuredContent"]["error_code"] == "grant_inactive"

    # Digest drift invalidates even an unused active grant
    req3 = approval.request_tool_access(
        binding=binding,
        tool_id="query_post_login_activity",
        scope=req.scope.to_dict(),
        reason="check post login",
        evidence_refs=[],
    )
    g3 = approval.decide_tool_access(
        access_request_id=req3["access_request_id"], decision="grant", session_ctx=rev_ctx, max_uses=2,
    )["grant"]
    with pytest.raises(ApprovalError) as drift_exc:
        approval.claim_tool_grant_usage(
            grant_id=g3["grant_id"],
            binding=binding,
            tool_id="query_post_login_activity",
            current_digests={
                "schema_sha256": "tampered" + "0" * 56,
                "handler_sha256": g3["handler_sha256"],
                "policy_sha256": g3["policy_sha256"],
            },
            invocation_id="inv-drift-1",
        )
    assert drift_exc.value.code == "grant_digest_mismatch"

    # Propose draft via MCP -> action facade blocked until confirmed -> then returns same single execution_id
    draft = mcp.handle_message({
        "jsonrpc": "2.0", "id": "6", "method": "tools/call",
        "params": {
            "name": "propose_remediation",
            "arguments": {
                "expected_inventory_revision": "rev-1",
                "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            },
        },
    })["result"]["structuredContent"]
    assert draft["status"] == "awaiting_review"

    unapproved_act = mcp.handle_message({
        "jsonrpc": "2.0", "id": "7", "method": "tools/call",
        "params": {
            "name": "block_source_ip_temporary",
            "arguments": {"plan_id": draft["plan_id"], "expected_plan_sha256": draft["plan_sha256"]},
        },
    })["result"]["structuredContent"]
    assert unapproved_act["error_code"] == "approval_required"

    rev_step = approval.review_plan(draft["plan_id"], app_reauth)
    conf_step = approval.confirm_plan(
        plan_id=draft["plan_id"],
        expected_plan_sha256=draft["plan_sha256"],
        challenge_token=rev_step["challenge_token"],
        session_ctx=app_reauth,
    )
    act1 = mcp.handle_message({
        "jsonrpc": "2.0", "id": "8", "method": "tools/call",
        "params": {
            "name": "block_source_ip_temporary",
            "arguments": {"plan_id": draft["plan_id"], "expected_plan_sha256": draft["plan_sha256"]},
        },
    })["result"]["structuredContent"]
    act2 = mcp.handle_message({
        "jsonrpc": "2.0", "id": "9", "method": "tools/call",
        "params": {
            "name": "block_source_ip_temporary",
            "arguments": {"plan_id": draft["plan_id"], "expected_plan_sha256": draft["plan_sha256"]},
        },
    })["result"]["structuredContent"]
    assert act1["execution_id"] == conf_step["execution_id"] == act2["execution_id"]
    assert len(rem_store.list_executions(plan_id=draft["plan_id"])) == 1


def test_http_remediation_endpoints_fail_closed_when_disabled_and_work_when_enabled(tmp_path, monkeypatch):
    now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
    _, _, snapshot = _make_evidence(monkeypatch, now=now, request_id="req-http-1")

    base_cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 5},
        "wazuh_indexer": {
            "host": "192.0.2.10", "port": 9200, "protocol": "https",
            "user": "reader", "password": "CHANGE_ME", "verify_ssl": False,
        },
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "notifications": {
            "telegram": {"env_file": "telegram.test-missing.env"},
            "gmail": {"env_file": "gmail.test-missing.env"},
        },
        "dashboard": {
            "host": "127.0.0.1", "port": 8765,
            "database_path": str(tmp_path / "disabled.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
        },
        "operator_auth": {"enabled": False},
        "remediation": {"enabled": False},
    }
    disabled_app = dashboard.create_app(cfg=base_cfg, start_runtime=False)
    assert disabled_app.test_client().get("/api/remediation/plans").status_code == 403

    # Auth enabled, remediation disabled -> plan draft & review allowed, confirm fails closed 403
    half_cfg = {
        **base_cfg,
        "dashboard": {**base_cfg["dashboard"], "database_path": str(tmp_path / "half.db")},
        "operator_auth": {
            "enabled": True,
            "bootstrap_operator": {
                "operator_id": "op-app",
                "username": "soc-approver",
                "role": "approver",
                "password_hash": hash_operator_password("Http-Approver-Pass!2026"),
            },
        },
        "remediation": {
            "enabled": False,
            "inventory": [{
                "asset_id": "asset-001", "agent_id": "001",
                "hostname": "victim-ubuntu", "ip_address": "198.51.100.20",
                "inventory_revision": "rev-1",
            }],
        },
    }
    half_app = dashboard.create_app(cfg=half_cfg, start_runtime=False)
    half_client = half_app.test_client()
    half_login = half_client.post("/api/auth/login", json={"username": "soc-approver", "password": "Http-Approver-Pass!2026"})
    half_csrf = half_login.get_json()["csrf_token"]
    half_reauth = half_client.post(
        "/api/auth/reauth", json={"password": "Http-Approver-Pass!2026"}, headers={"X-CSRF-Token": half_csrf},
    )
    half_csrf = half_reauth.get_json()["csrf_token"]

    create_half = half_client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-http-1", "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": half_csrf},
    )
    assert create_half.status_code == 201
    half_plan_id = create_half.get_json()["plan"]["plan_id"]
    half_plan_sha = create_half.get_json()["plan"]["plan_sha256"]
    half_rev = half_client.post(f"/api/remediation/plans/{half_plan_id}/review", json={}, headers={"X-CSRF-Token": half_csrf})
    assert half_rev.status_code == 200

    # GET plan detail must never expose challenge_token or challenge_sha256
    detail_json = json.dumps(half_client.get(f"/api/remediation/plans/{half_plan_id}").get_json())
    assert half_rev.get_json()["challenge_token"] not in detail_json

    blocked_confirm = half_client.post(
        f"/api/remediation/plans/{half_plan_id}/confirm",
        json={"expected_plan_sha256": half_plan_sha, "challenge_token": half_rev.get_json()["challenge_token"]},
        headers={"X-CSRF-Token": half_csrf},
    )
    assert blocked_confirm.status_code == 403
    assert blocked_confirm.get_json()["code"] == "remediation_disabled"

    # Both enabled -> full HTTP confirm creates single queued fake execution
    full_cfg = {
        **half_cfg,
        "dashboard": {**base_cfg["dashboard"], "database_path": str(tmp_path / "full.db")},
        "remediation": {**half_cfg["remediation"], "enabled": True},
    }
    full_app = dashboard.create_app(cfg=full_cfg, start_runtime=False)
    c = full_app.test_client()
    c.post("/api/auth/login", json={"username": "soc-approver", "password": "Http-Approver-Pass!2026"})
    csrf1 = c.get("/api/auth/status").get_json()["csrf_token"]
    csrf2 = c.post("/api/auth/reauth", json={"password": "Http-Approver-Pass!2026"}, headers={"X-CSRF-Token": csrf1}).get_json()["csrf_token"]

    created = c.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-http-1", "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": csrf2},
    ).get_json()["plan"]
    rev = c.post(f"/api/remediation/plans/{created['plan_id']}/review", json={}, headers={"X-CSRF-Token": csrf2}).get_json()
    conf = c.post(
        f"/api/remediation/plans/{created['plan_id']}/confirm",
        json={"expected_plan_sha256": created["plan_sha256"], "challenge_token": rev["challenge_token"]},
        headers={"X-CSRF-Token": csrf2},
    )
    assert conf.status_code == 200
    assert conf.get_json()["execution_mode"] == "fake_dry_run"
    assert len(c.get("/api/remediation/executions").get_json()["executions"]) == 1


def test_duplicate_plan_version_is_409_conflict_without_side_effects(tmp_path, monkeypatch):
    """#48: reusing (request_id, plan_version) is a typed 409, not a raw sqlite IntegrityError (HTTP 500)."""
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, _ = _setup_env(tmp_path, clock=lambda: now[0])
    _, _, snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-dup-1")
    _, ctx = auth.reauthenticate(
        auth.authenticate("soc-approver", "Approver-Strong-Pass!1")[0],
        "Approver-Strong-Pass!1",
    )

    def build(version, source_ip):
        return planner.build_plan(
            request_id="req-dup-1", target_agent_id="001", expected_inventory_revision="rev-1",
            proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": source_ip}}],
            evidence_snapshot=snapshot, plan_version=version,
        )

    b1 = build(1, "203.0.113.50")
    approval.submit_plan(b1, ctx)
    r1 = approval.review_plan(b1["plan_id"], ctx)
    events_before = len(rem_store.list_events(request_id="req-dup-1"))

    now[0] += timedelta(seconds=5)
    dup_other_content = build(1, "203.0.113.51")
    assert dup_other_content["plan_id"] != b1["plan_id"]
    # Same version with different content, and an exact resubmission of v1.
    for bundle in (dup_other_content, b1):
        with pytest.raises(ApprovalError) as exc:
            approval.submit_plan(bundle, ctx)
        assert exc.value.code == "plan_version_conflict"
        assert exc.value.http_status == 409
        assert b1["plan_id"] in str(exc.value)
        assert "plan_version 2" in str(exc.value)

    # Zero side effects: v1 is not superseded and its challenge is still active and confirmable.
    plans = rem_store.list_plans(request_id="req-dup-1")
    assert [(p["plan_id"], p["status"]) for p in plans] == [(b1["plan_id"], "awaiting_confirmation")]
    assert rem_store.get_active_challenge_meta(b1["plan_id"]) is not None
    assert len(rem_store.list_events(request_id="req-dup-1")) == events_before
    approval.confirm_plan(
        plan_id=b1["plan_id"],
        expected_plan_sha256=b1["plan_sha256"],
        challenge_token=r1["challenge_token"],
        session_ctx=ctx,
    )
    assert rem_store.get_plan(b1["plan_id"])["status"] == "approved"

    # The next version is accepted; reusing it afterwards is rejected the same way.
    approval.submit_plan(build(2, "203.0.113.52"), ctx)
    with pytest.raises(ApprovalError) as exc2:
        approval.submit_plan(build(2, "203.0.113.53"), ctx)
    assert exc2.value.code == "plan_version_conflict"
    assert "plan_version 3" in str(exc2.value)
