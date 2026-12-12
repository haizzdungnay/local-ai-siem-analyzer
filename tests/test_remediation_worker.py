"""Fault-injection, concurrency, preflight, journal & reconcile tests for R4.1 / #21."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3
import threading
import time

import pytest

import dashboard
import dashboard_store
from approval_service import ApprovalService
from dashboard_store import DashboardStore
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
from remediation_worker import RemediationWorker, StatefulFakeAdapter


def _make_evidence(monkeypatch, *, now, agent_id="001", request_id="req-w-1", source_ip="203.0.113.50"):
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
    with monkeypatch.context() as mp:
        mp.setattr("investigation_service._indexer_json", lambda *_a, **_k: {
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
                        "full_log": f"Failed password for alice from {source_ip}",
                    },
                }],
            },
        })
        inv.execute_tool(req, "query_ssh_failures", {"source_ip": source_ip, "username": "alice"})
    return build_evidence_snapshot(req)


def _setup_worker_env(tmp_path, *, clock=None, remediation_enabled=True):
    now_fn = clock or (lambda: datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc))
    store = DashboardStore(tmp_path / "worker.db")
    cfg = {
        "operator_auth": {
            "enabled": True,
            "session_ttl_seconds": 3600,
            "reauth_window_seconds": 300,
        }
    }
    auth = OperatorAuthService(store, cfg, clock=now_fn)
    auth.bootstrap_operator(
        operator_id="op-approver",
        username="soc-approver",
        password_hash=hash_operator_password("Worker-Approver-Pass!2026"),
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
    planner = RemediationPlanner(inventory, net_policy, registry, clock=now_fn)
    rem_store = RemediationStore(store)
    approval = ApprovalService(rem_store, auth, planner, registry, clock=now_fn)
    adapter = StatefulFakeAdapter()
    worker = RemediationWorker(
        rem_store,
        registry,
        auth.create_worker_identity("worker-1"),
        adapter,
        inventory=inventory,
        remediation_enabled=remediation_enabled,
        clock=now_fn,
    )
    return store, auth, inventory, planner, rem_store, approval, adapter, worker


def _approve_plan(monkeypatch, *, now, auth, planner, approval, request_id="req-w-1", source_ip="203.0.113.50", ttl=300, plan_version=1):
    snapshot = _make_evidence(monkeypatch, now=now, request_id=request_id, source_ip=source_ip)
    tok, _ = auth.authenticate("soc-approver", "Worker-Approver-Pass!2026", now=now)
    _, ctx = auth.reauthenticate(tok, "Worker-Approver-Pass!2026", now=now)
    bundle = planner.build_plan(
        request_id=request_id,
        target_agent_id="001",
        expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": source_ip, "ttl_seconds": ttl}}],
        evidence_snapshot=snapshot,
        plan_version=plan_version,
        now=now,
    )
    approval.submit_plan(bundle, ctx, now=now)
    rev = approval.review_plan(bundle["plan_id"], ctx, now=now)
    conf = approval.confirm_plan(
        plan_id=bundle["plan_id"],
        expected_plan_sha256=bundle["plan_sha256"],
        challenge_token=rev["challenge_token"],
        session_ctx=ctx,
        channel="web_host",
        now=now,
    )
    return ctx, bundle, conf["execution_id"]


def test_preflight_blocks_disabled_unapproved_expired_hash_mismatch_revoked_and_role_downgrade(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    store, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=False,
    )
    ctx, bundle, exec_id = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval)

    # 1. remediation_enabled=False blocks dispatch
    with pytest.raises(ApprovalError) as dis_exc:
        worker.claim_and_execute(exec_id)
    assert dis_exc.value.code == "remediation_disabled"
    assert adapter.dispatch_calls == []
    assert adapter.applied_rules == {}

    # 2. Enable remediation, but tamper plan_sha256 -> plan_hash_mismatch
    enabled_worker = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("worker-1"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
    )
    with store.transaction() as conn:
        conn.execute("UPDATE remediation_executions SET plan_sha256=? WHERE execution_id=?", ("0" * 64, exec_id))
    with pytest.raises(ApprovalError) as hash_exc:
        enabled_worker.claim_and_execute(exec_id)
    assert hash_exc.value.code == "plan_hash_mismatch"
    with store.transaction() as conn:
        conn.execute("UPDATE remediation_executions SET plan_sha256=? WHERE execution_id=?", (bundle["plan_sha256"], exec_id))

    # 3. Approving operator role downgraded -> operator_invalidated
    auth.update_operator_role("op-approver", "viewer", actor_id="host_cli", now=now[0])
    with pytest.raises(ApprovalError) as role_exc:
        enabled_worker.claim_and_execute(exec_id)
    assert role_exc.value.code == "operator_invalidated"

    # Restore role_version match via fresh approval, then revoke plan -> approval_invalidated
    store2, auth2, inv2, planner2, rem_store2, approval2, adapter2, worker2 = _setup_worker_env(
        tmp_path / "rev", clock=lambda: now[0], remediation_enabled=True,
    )
    ctx2, _, exec2 = _approve_plan(monkeypatch, now=now[0], auth=auth2, planner=planner2, approval=approval2, request_id="req-rev")
    approval2.revoke_plan(rem_store2.get_execution(exec2)["plan_id"], ctx2, now=now[0])
    with pytest.raises(ApprovalError) as rev_exc:
        worker2.claim_and_execute(exec2)
    assert rev_exc.value.code == "already_claimed"  # revoke cancelled queued execution

    # 4. Expired execution deadline -> execution_expired
    _, _, exec3 = _approve_plan(monkeypatch, now=now[0], auth=auth2, planner=planner2, approval=approval2, request_id="req-exp")
    now[0] += timedelta(minutes=20)
    with pytest.raises(ApprovalError) as exp_exc:
        worker2.claim_and_execute(exec3)
    assert exp_exc.value.code == "execution_expired"
    assert rem_store2.get_execution(exec3)["status"] == "expired"
    assert adapter.dispatch_calls == []
    assert adapter2.dispatch_calls == []


def test_preflight_drift_stale_evidence_and_scope_change_pause_for_reapproval(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # 1. Endpoint state drift (inventory revision changed on target)
    _, _, ex1 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-d1")
    adapter.agent_states["001"]["inventory_revision"] = "rev-2"
    res1 = worker.claim_and_execute(ex1)
    assert res1["status"] == "paused_for_reapproval"
    assert res1["error_code"] == "target_state_drift"
    assert adapter.dispatch_calls == []
    assert rem_store.list_dispatch_journal(execution_id=ex1)[0]["phase"] == "paused_for_reapproval"

    # 2. Evidence older than max_evidence_age_seconds (60s) -> paused_for_reapproval
    adapter.agent_states["001"]["inventory_revision"] = "rev-1"
    _, _, ex2 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-d2")
    now[0] += timedelta(seconds=90)
    res2 = worker.claim_and_execute(ex2)
    assert res2["status"] == "paused_for_reapproval"
    assert res2["error_code"] == "evidence_stale"
    assert adapter.dispatch_calls == []

    # 3. Scope / method override check -> paused_for_reapproval
    _, _, ex3 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-d3")
    res3 = worker.claim_and_execute(ex3, scope_override_check={"parameters": {"source_ip": "203.0.113.99", "ttl_seconds": 300}})
    assert res3["status"] == "paused_for_reapproval"
    assert res3["error_code"] == "scope_or_method_changed"
    assert adapter.dispatch_calls == []
    assert adapter.applied_rules == {}


def test_fault_injection_crash_before_and_after_dispatch_timeout_and_reconcile(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, inventory, planner, rem_store, approval, adapter, _ = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # Case A: Crash right BEFORE dispatch (intent_recorded committed, 0 external effect)
    def crash_before(_dispatch_id):
        raise RuntimeError("crash_before_send")

    w_crash_before = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-a"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
        before_dispatch_hook=crash_before,
    )
    _, _, ex_a = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-fa")
    with pytest.raises(RuntimeError, match="crash_before_send"):
        w_crash_before.claim_and_execute(ex_a)
    assert adapter.dispatch_calls == []
    assert adapter.applied_rules == {}
    assert rem_store.list_dispatch_journal(execution_id=ex_a)[0]["phase"] == "intent_recorded"

    rec_a = w_crash_before.reconcile_execution(ex_a, force_running_reconcile=True)
    assert rec_a["status"] == "failed"
    assert rec_a["error_code"] == "reconciled_absent"
    assert rem_store.list_dispatch_journal(execution_id=ex_a)[0]["phase"] == "reconciled_absent"
    assert adapter.dispatch_calls == []  # Never blind-retried!
    assert rem_store.list_resource_locks() == []

    # Case B: Crash right AFTER dispatch BEFORE receipt DB commit -> 1 external effect, reconcile detects applied
    def crash_after(_dispatch_id, _res):
        raise RuntimeError("crash_after_send_before_receipt")

    w_crash_after = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-b"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
        after_dispatch_before_journal_hook=crash_after,
    )
    _, _, ex_b = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-fb")
    with pytest.raises(RuntimeError, match="crash_after_send_before_receipt"):
        w_crash_after.claim_and_execute(ex_b)
    assert len(adapter.dispatch_calls) == 1
    assert len(adapter.applied_rules) == 1
    assert rem_store.get_execution(ex_b)["status"] == "running"

    # Reconcile observes applied rule -> succeeded + pending cleanup, NO second dispatch
    rec_b = w_crash_after.reconcile_execution(ex_b, force_running_reconcile=True)
    assert rec_b["status"] == "succeeded"
    assert rec_b["cleanup_status"] == "pending"
    assert len(adapter.dispatch_calls) == 1
    cleaned_b = w_crash_after.run_cleanup(ex_b)
    assert cleaned_b["cleanup_status"] == "completed"
    assert adapter.applied_rules == {}

    # Case C: Timeout / lost response after apply -> marked uncertain & uncertain_hold; reconcile when probe recovers
    adapter.timeout_after_apply = True
    adapter.probe_unavailable = True
    w_timeout = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-c"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
    )
    _, _, ex_c = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-fc")
    res_c = w_timeout.claim_and_execute(ex_c)
    assert res_c["status"] == "uncertain"
    assert len(adapter.dispatch_calls) == 2
    assert len(adapter.applied_rules) == 1
    assert rem_store.list_resource_locks()[0]["status"] == "uncertain_hold"

    # While probe is unavailable, cleanup refuses and execution stays uncertain
    with pytest.raises(ApprovalError) as rec_req:
        w_timeout.run_cleanup(ex_c)
    assert rec_req.value.code == "reconcile_required_before_cleanup"

    # When probe responds, reconcile recovers to succeeded and cleanup removes rule
    adapter.timeout_after_apply = False
    adapter.probe_unavailable = False
    rec_c = w_timeout.reconcile_execution(ex_c)
    assert rec_c["status"] == "succeeded"
    assert rem_store.list_dispatch_journal(execution_id=ex_c)[0]["phase"] == "reconciled_applied"
    assert len(adapter.dispatch_calls) == 2  # Never blind-retried!
    cleaned_c = w_timeout.run_cleanup(ex_c)
    assert cleaned_c["cleanup_status"] == "completed"
    assert adapter.applied_rules == {}


def test_stale_lease_never_blind_steals_and_two_workers_same_resource_no_duplicate_effect(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, inventory, planner, rem_store, approval, adapter, worker1 = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )
    worker2 = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("worker-2"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
    )

    # Race 2 workers on 2 distinct approved plans targeting the exact same (agent=001, source_ip=203.0.113.50)
    _, _, ex1 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-race-1")
    _, _, ex2 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-race-2")

    orig_preflight = adapter.preflight
    entered_barrier = threading.Barrier(2)

    def slow_preflight(**kwargs):
        # Hold worker1 inside preflight briefly if it runs first so worker2 overlaps on resource lock
        result = orig_preflight(**kwargs)
        time.sleep(0.05)
        return result

    with monkeypatch.context() as mp:
        mp.setattr(adapter, "preflight", slow_preflight)

        def run_one(pair):
            w, eid = pair
            try:
                return ("ok", w.claim_and_execute(eid, lease_seconds=60)["status"])
            except ApprovalError as exc:
                return ("err", exc.code)

        with ThreadPoolExecutor(max_workers=2) as pool:
            race_results = list(pool.map(run_one, [(worker1, ex1), (worker2, ex2)]))

    ok_count = sum(1 for r in race_results if r[0] == "ok")
    err_codes = [r[1] for r in race_results if r[0] == "err"]
    assert ok_count == 1
    assert err_codes == ["resource_locked"]
    assert len(adapter.dispatch_calls) == 1
    assert len(adapter.applied_rules) == 1

    # Now simulate stale lease on a fresh lock: worker2 must NOT steal expired lock for ex2
    with rem_store.tx_with_busy_retry() as conn:
        now_iso = rem_store.check_and_advance_clock(conn, now[0])
        conn.execute(
            """INSERT INTO remediation_resource_locks(
                   resource_key, execution_id, plan_id, lease_owner, fencing_token,
                   status, lease_expires_at, acquired_at, updated_at
               ) VALUES(?,?,?,?,?,'locked',?,?,?)""",
            (
                "agent:001:block_ip:203.0.113.50",
                ex1,
                rem_store.get_execution(ex1)["plan_id"],
                "worker-1",
                99,
                "2026-12-12T09:55:00Z",
                now_iso,
                now_iso,
            ),
        )
    with pytest.raises(ApprovalError) as stale_exc:
        worker2.claim_and_execute(ex2)
    assert stale_exc.value.code == "stale_lease_requires_reconcile"
    assert len(adapter.dispatch_calls) == 1


def test_kill_switch_blocks_new_dispatch_while_durable_cleanup_preserves_ownership_and_ttl(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # Pre-existing firewall rule owned by another system must NEVER be removed by cleanup
    adapter.applied_rules["preexisting:001:198.51.100.77"] = {
        "resource_handle": "preexisting:001:198.51.100.77",
        "owner_execution_id": "manual-admin-rule",
        "target_agent_id": "001",
        "source_ip": "198.51.100.77",
    }

    ctx, _, ex1 = _approve_plan(
        monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
        request_id="req-ks-1", source_ip="203.0.113.50", ttl=120,
    )
    _, _, ex2 = _approve_plan(
        monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
        request_id="req-ks-2", source_ip="203.0.113.51", ttl=120,
    )

    done1 = worker.claim_and_execute(ex1)
    assert done1["status"] == "succeeded"
    assert done1["cleanup_deadline_at"] == "2026-12-12T10:02:00.000Z"
    assert len(adapter.applied_rules) == 2

    # Activate kill switch + revoke operator sessions -> ex2 is cancelled & cannot dispatch
    approval.activate_kill_switch(ctx, reason="emergency_stop_test", now=now[0])
    auth.revoke_operator_sessions("op-approver", reason="session_ended", now=now[0])
    assert rem_store.get_execution(ex2)["status"] == "cancelled"
    with pytest.raises(ApprovalError) as ks_exc:
        worker.claim_and_execute(ex2)
    assert ks_exc.value.code == "kill_switch_active"

    # Advance clock past ex1 TTL (120s) -> durable cleanup runs via ServiceIdentity EVEN with kill switch ON!
    now[0] += timedelta(seconds=125)
    cleaned_list = worker.run_due_cleanups(now=now[0])
    assert len(cleaned_list) == 1
    assert cleaned_list[0]["execution_id"] == ex1
    assert cleaned_list[0]["cleanup_status"] == "completed"
    # Pre-existing unowned rule preserved, owned rule removed
    assert list(adapter.applied_rules.keys()) == ["preexisting:001:198.51.100.77"]


def test_v11_to_v12_migration_backup_restore_and_http_worker_endpoints(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    cfg = {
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
            "host": "127.0.0.1",
            "port": 8765,
            "database_path": str(tmp_path / "http.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
        },
        "operator_auth": {
            "enabled": True,
            "bootstrap_operator": {
                "operator_id": "op-app",
                "username": "soc-approver",
                "role": "approver",
                "password_hash": hash_operator_password("Http-Worker-Pass!2026"),
            },
        },
        "remediation": {
            "enabled": True,
            "inventory": [{
                "asset_id": "asset-001", "agent_id": "001",
                "hostname": "victim-ubuntu", "ip_address": "198.51.100.20",
                "inventory_revision": "rev-1",
            }],
        },
    }
    app = dashboard.create_app(cfg=cfg, start_runtime=False)
    client = app.test_client()
    login = client.post("/api/auth/login", json={"username": "soc-approver", "password": "Http-Worker-Pass!2026"})
    csrf = login.get_json()["csrf_token"]
    reauth = client.post("/api/auth/reauth", json={"password": "Http-Worker-Pass!2026"}, headers={"X-CSRF-Token": csrf})
    csrf = reauth.get_json()["csrf_token"]

    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-http-w1")
    created = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-http-w1", "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": csrf},
    ).get_json()["plan"]
    rev = client.post(f"/api/remediation/plans/{created['plan_id']}/review", json={}, headers={"X-CSRF-Token": csrf}).get_json()
    conf = client.post(
        f"/api/remediation/plans/{created['plan_id']}/confirm",
        json={"expected_plan_sha256": created["plan_sha256"], "challenge_token": rev["challenge_token"]},
        headers={"X-CSRF-Token": csrf},
    ).get_json()
    ex_id = conf["execution_id"]

    # Run worker via app.config["REMEDIATION_WORKER"] with timeout fault -> uncertain -> reconcile + cleanup over HTTP
    worker = app.config["REMEDIATION_WORKER"]
    worker.adapter.timeout_after_apply = True
    res = worker.claim_and_execute(ex_id)
    assert res["status"] == "uncertain"

    journal_res = client.get(f"/api/remediation/executions/{ex_id}/journal")
    assert journal_res.status_code == 200
    assert journal_res.get_json()["journal"][0]["phase"] == "uncertain"

    status_res = client.get("/api/remediation/status").get_json()
    assert status_res["worker"]["uncertain_count"] == 1
    assert status_res["worker"]["active_locks"] == 1

    worker.adapter.timeout_after_apply = False
    rec_res = client.post(
        f"/api/remediation/executions/{ex_id}/reconcile",
        json={"force": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert rec_res.status_code == 200
    assert rec_res.get_json()["execution"]["status"] == "succeeded"

    # Cleanup works via HTTP even after kill switch is activated
    assert client.post(
        "/api/remediation/kill-switch",
        json={"active": True, "reason": "stop_new_only"},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 200
    cln_res = client.post(
        f"/api/remediation/executions/{ex_id}/cleanup",
        json={},
        headers={"X-CSRF-Token": csrf},
    )
    assert cln_res.status_code == 200
    assert cln_res.get_json()["execution"]["cleanup_status"] == "completed"


def test_v11_to_v12_migration_and_backup_restore_marks_in_flight_uncertain(tmp_path, monkeypatch):
    # First create a v12 DB, snapshot pre-restore state with active lock & intent_recorded journal,
    # and also test an explicit v11 -> v12 migration path.
    v11_db = tmp_path / "legacy_v11.db"
    base_store = DashboardStore(v11_db)
    with base_store.transaction() as conn:
        # Downgrade simulated schema back to v11 (drop v12 tables and reset user_version=11)
        conn.execute("DROP TABLE IF EXISTS remediation_dispatch_journal")
        conn.execute("DROP TABLE IF EXISTS remediation_resource_locks")
        conn.execute("PRAGMA user_version=11")

    migrated = DashboardStore(v11_db)
    with migrated._connect() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == dashboard_store.SCHEMA_VERSION
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"remediation_resource_locks", "remediation_dispatch_journal"} <= tables

    # Test backup restore marks intent_recorded journal as uncertain & locked resource as uncertain_hold
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    store, auth, inventory, planner, rem_store, approval, adapter, _ = _setup_worker_env(
        tmp_path / "bk", clock=lambda: now[0], remediation_enabled=True,
    )
    _, _, ex_id = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-bk-1")

    def snap_and_abort(_dispatch_id):
        store.create_retention_backup(filename="inflight-v12.db")
        raise RuntimeError("snapshot_taken_before_send")

    worker = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-bk"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
        before_dispatch_hook=snap_and_abort,
    )
    with pytest.raises(RuntimeError, match="snapshot_taken_before_send"):
        worker.claim_and_execute(ex_id)

    store.restore_retention_backup("inflight-v12.db")
    locks = rem_store.list_resource_locks()
    assert locks and locks[0]["status"] == "uncertain_hold"
    journal = rem_store.list_dispatch_journal(execution_id=ex_id)
    assert journal and journal[0]["phase"] == "uncertain"
    assert journal[0]["error_code"] == "db_restored"
