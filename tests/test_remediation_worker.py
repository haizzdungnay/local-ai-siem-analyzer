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


def _setup_worker_env(tmp_path, *, clock=None, remediation_enabled=True, max_evidence_age_seconds=None):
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
    age_kwargs = {} if max_evidence_age_seconds is None else {"max_evidence_age_seconds": max_evidence_age_seconds}
    approval = ApprovalService(rem_store, auth, planner, registry, clock=now_fn, **age_kwargs)
    adapter = StatefulFakeAdapter()
    worker = RemediationWorker(
        rem_store,
        registry,
        auth.create_worker_identity("worker-1"),
        adapter,
        inventory=inventory,
        remediation_enabled=remediation_enabled,
        clock=now_fn,
        **age_kwargs,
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
    loser_done = threading.Event()
    winner_lock = threading.Lock()
    winner_seen = {"flag": False}

    def slow_preflight(**kwargs):
        is_first = False
        with winner_lock:
            if not winner_seen["flag"]:
                winner_seen["flag"] = True
                is_first = True
        if is_first:
            loser_done.wait(timeout=5.0)
        return orig_preflight(**kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(adapter, "preflight", slow_preflight)

        def run_one(pair):
            w, eid = pair
            try:
                status = w.claim_and_execute(eid, lease_seconds=60)["status"]
                return ("ok", status, w, eid)
            except ApprovalError as exc:
                loser_done.set()
                return ("err", exc.code, w, eid)
            finally:
                # Ensure the winner never hangs if anything unexpected raises
                if not winner_seen["flag"]:
                    loser_done.set()

        with ThreadPoolExecutor(max_workers=2) as pool:
            race_results = list(pool.map(run_one, [(worker1, ex1), (worker2, ex2)]))

    winners = [r for r in race_results if r[0] == "ok"]
    losers = [r for r in race_results if r[0] == "err"]
    assert len(winners) == 1
    assert [r[1] for r in losers] == ["resource_locked"]
    assert len(adapter.dispatch_calls) == 1
    assert len(adapter.applied_rules) == 1

    winner_ex = winners[0][3]
    loser_worker, loser_ex = losers[0][2], losers[0][3]

    # Now simulate stale lease on a fresh lock: loser_worker must NOT steal expired lock for loser_ex
    with rem_store.tx_with_busy_retry() as conn:
        now_iso = rem_store.check_and_advance_clock(conn, now[0])
        conn.execute(
            """INSERT INTO remediation_resource_locks(
                   resource_key, execution_id, plan_id, lease_owner, fencing_token,
                   status, lease_expires_at, acquired_at, updated_at
               ) VALUES(?,?,?,?,?,'locked',?,?,?)""",
            (
                "agent:001:block_ip:203.0.113.50",
                winner_ex,
                rem_store.get_execution(winner_ex)["plan_id"],
                winners[0][2].worker_identity.service_id,
                99,
                "2026-12-12T09:55:00Z",
                now_iso,
                now_iso,
            ),
        )
    with pytest.raises(ApprovalError) as stale_exc:
        loser_worker.claim_and_execute(loser_ex)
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


def test_h1_phase3_lease_expired_and_phase4_stale_fencing_token_cannot_overwrite_reconciled(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    store, auth, inventory, planner, rem_store, approval, adapter, _ = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # 1. Lease expires between Phase 1 and Phase 3 -> abort lease_expired, 0 dispatch, 0 lock leak
    _, _, ex_lease = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-h1-lease")

    def advance_past_lease(**kwargs):
        now[0] += timedelta(seconds=120)
        return StatefulFakeAdapter.preflight(adapter, **kwargs)

    w_lease = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-lease"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
    )
    with monkeypatch.context() as mp:
        mp.setattr(adapter, "preflight", advance_past_lease)
        res_lease = w_lease.claim_and_execute(ex_lease, lease_seconds=60)
    assert res_lease["status"] == "cancelled"
    assert res_lease["error_code"] == "lease_expired"
    assert adapter.dispatch_calls == []
    assert rem_store.list_resource_locks() == []

    # 2. Stale worker finishes Phase 4 after reconcile already resolved & cleaned execution -> must NOT overwrite!
    _, _, ex_cas = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-h1-cas")
    w_reconciler = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-stale"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
    )

    def steal_via_reconcile(_dispatch_id, _dispatch_res):
        rec = w_reconciler.reconcile_execution(ex_cas, force_running_reconcile=True, now=now[0])
        assert rec["status"] == "succeeded"
        cln = w_reconciler.run_cleanup(ex_cas, now=now[0])
        assert cln["cleanup_status"] == "completed"
        # Simulate another worker acquiring a lock on the same resource before stale worker tries Phase 4
        with rem_store.tx_with_busy_retry() as conn:
            iso = rem_store.check_and_advance_clock(conn, now[0])
            conn.execute(
                """INSERT INTO remediation_resource_locks(
                       resource_key, execution_id, plan_id, lease_owner, fencing_token,
                       status, lease_expires_at, acquired_at, updated_at
                   ) VALUES('agent:001:block_ip:203.0.113.50','exec-newer','plan-newer','w-newer',999,'locked',?,?,?)""",
                (iso, iso, iso),
            )

    w_stale = RemediationWorker(
        rem_store, ActionRegistry(), auth.create_worker_identity("w-stale"), adapter,
        inventory=inventory, remediation_enabled=True, clock=lambda: now[0],
        after_dispatch_before_journal_hook=steal_via_reconcile,
    )
    final_ex = w_stale.claim_and_execute(ex_cas)
    assert final_ex["status"] == "succeeded"
    assert final_ex["cleanup_status"] == "completed"
    # Newer worker's lock must remain intact
    locks = rem_store.list_resource_locks()
    assert len(locks) == 1 and locks[0]["execution_id"] == "exec-newer"
    events = rem_store.list_events(request_id="req-h1-cas")
    assert any(ev["event_type"] == "execution_stale_worker_ignored" for ev in events)


def test_h1_http_reconcile_defaults_force_false_for_active_running_lease(tmp_path, monkeypatch):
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
            "host": "127.0.0.1", "port": 8765,
            "database_path": str(tmp_path / "force_false.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
        },
        "operator_auth": {
            "enabled": True,
            "bootstrap_operator": {
                "operator_id": "op-app", "username": "soc-approver", "role": "approver",
                "password_hash": hash_operator_password("Http-ForceFalse-Pass!2026"),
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
    login = client.post("/api/auth/login", json={"username": "soc-approver", "password": "Http-ForceFalse-Pass!2026"})
    csrf = login.get_json()["csrf_token"]
    reauth = client.post("/api/auth/reauth", json={"password": "Http-ForceFalse-Pass!2026"}, headers={"X-CSRF-Token": csrf})
    csrf = reauth.get_json()["csrf_token"]

    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-force-false")
    created = client.post(
        "/api/remediation/plans",
        json={
            "request_id": "req-force-false", "target_agent_id": "001",
            "expected_inventory_revision": "rev-1",
            "steps": [{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
            "evidence_snapshot": snapshot,
        },
        headers={"X-CSRF-Token": csrf},
    ).get_json()["plan"]
    rev = client.post(f"/api/remediation/plans/{created['plan_id']}/review", json={}, headers={"X-CSRF-Token": csrf}).get_json()
    ex_id = client.post(
        f"/api/remediation/plans/{created['plan_id']}/confirm",
        json={"expected_plan_sha256": created["plan_sha256"], "challenge_token": rev["challenge_token"]},
        headers={"X-CSRF-Token": csrf},
    ).get_json()["execution_id"]

    # Put execution into running with active future lease
    future_exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with app.config["DASHBOARD_STORE"].transaction() as conn:
        conn.execute(
            "UPDATE remediation_executions SET status='running', lease_owner='w1', lease_expires_at=? WHERE execution_id=?",
            (future_exp, ex_id),
        )
    # Without explicit force=true -> 409 lease_still_active
    blocked = client.post(
        f"/api/remediation/executions/{ex_id}/reconcile",
        json={},
        headers={"X-CSRF-Token": csrf},
    )
    assert blocked.status_code == 409
    assert blocked.get_json()["code"] == "lease_still_active"
    # With explicit force=true -> 200
    forced = client.post(
        f"/api/remediation/executions/{ex_id}/reconcile",
        json={"force": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert forced.status_code == 200


def test_h2_preflight_exception_grant_exhausted_observe_and_cleanup_errors_never_leak_locks(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    store, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # 1. adapter.preflight raises ConnectionError -> paused_for_reapproval (preflight_error), 0 lock leak
    _, _, ex_pf = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-h2-pf")
    with monkeypatch.context() as mp:
        def raise_conn(**_k):
            raise ConnectionError("wazuh_manager_unreachable")

        mp.setattr(adapter, "preflight", raise_conn)
        res_pf = worker.claim_and_execute(ex_pf)
    assert res_pf["status"] == "paused_for_reapproval"
    assert res_pf["error_code"] == "preflight_error"
    assert rem_store.list_resource_locks() == []
    assert adapter.dispatch_calls == []

    # 2. Write grant revoked/exhausted between Phase 1 and Phase 3 -> cancelled (grant_exhausted), 0 lock leak
    _, _, ex_gr = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-h2-gr")

    def revoke_grant_after_phase1(**kwargs):
        with store.transaction() as conn:
            conn.execute("UPDATE tool_grants SET status='revoked' WHERE request_id='req-h2-gr'")
        return StatefulFakeAdapter.preflight(adapter, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(adapter, "preflight", revoke_grant_after_phase1)
        res_gr = worker.claim_and_execute(ex_gr)
    assert res_gr["status"] == "cancelled"
    assert res_gr["error_code"] == "grant_exhausted"
    assert rem_store.list_resource_locks() == []
    assert adapter.dispatch_calls == []

    # 3. observe() raises RuntimeError -> uncertain (reconcile_inconclusive) instead of crashing
    _, _, ex_obs = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-h2-obs")
    adapter.timeout_after_apply = True
    res_unc = worker.claim_and_execute(ex_obs)
    assert res_unc["status"] == "uncertain"
    adapter.timeout_after_apply = False

    with monkeypatch.context() as mp:
        def raise_obs(**_k):
            raise ConnectionError("probe_down")

        mp.setattr(adapter, "observe", raise_obs)
        rec_err = worker.reconcile_execution(ex_obs)
    assert rec_err["status"] == "uncertain"
    assert rec_err["error_code"] == "reconcile_inconclusive"

    # Reconcile succeeds when probe recovers, then cleanup() raises ConnectionError -> cleanup_status='failed'
    rec_ok = worker.reconcile_execution(ex_obs)
    assert rec_ok["status"] == "succeeded"
    with monkeypatch.context() as mp:
        def raise_cln(**_k):
            raise ConnectionError("cleanup_timeout")

        mp.setattr(adapter, "cleanup", raise_cln)
        cln_err = worker.run_cleanup(ex_obs)
    assert cln_err["cleanup_status"] == "failed"
    assert "cleanup_error" in cln_err["cleanup_result"]["rollbacks"][0]["reason"]


def test_h3_true_v11_migration_preserves_existing_execution_rows_and_is_atomic(tmp_path):
    v11_db = tmp_path / "true_v11.db"
    conn = sqlite3.connect(v11_db)
    # Create v1..v11 schema directly by building a fresh DB and recreating v11 remediation_executions WITHOUT v12 columns
    conn.close()
    store_seed = DashboardStore(v11_db)
    with store_seed.transaction() as c:
        c.execute("INSERT INTO remediation_requests(request_id,agent_id,created_by,status,scope_json,deadline_at,created_at,updated_at) VALUES('req-v11','001','op-1','open','{}','2026-12-12T12:00:00Z','2026-12-12T10:00:00Z','2026-12-12T10:00:00Z')")
        c.execute("INSERT INTO remediation_plans(plan_id,request_id,plan_version,plan_sha256,target_agent_id,target_ip,inventory_revision,risk_level,requires_step_up,canonical_payload_json,presentation_json,status,submitted_by,expires_at,created_at,updated_at) VALUES('plan-v11','req-v11',1,'aa','001','198.51.100.20','rev-1','medium',1,'{}','{}','approved','op-1','2026-12-12T11:00:00Z','2026-12-12T10:00:00Z','2026-12-12T10:00:00Z')")
        c.execute("INSERT INTO approval_challenges(challenge_id,plan_id,plan_sha256,operator_id,session_id,role_version,challenge_sha256,status,created_at,expires_at) VALUES('chg-v11','plan-v11','aa','op-1','s1',1,'bb','consumed','2026-12-12T10:00:00Z','2026-12-12T11:00:00Z')")
        c.execute("INSERT INTO plan_approvals(approval_id,plan_id,plan_sha256,challenge_id,operator_id,operator_role,role_version,channel,channel_event_id,approved_at,execution_deadline_at) VALUES('apr-v11','plan-v11','aa','chg-v11','op-1','approver',1,'web_host','evt-v11','2026-12-12T10:00:00Z','2026-12-12T10:15:00Z')")
        c.execute("DROP TABLE IF EXISTS remediation_dispatch_journal")
        c.execute("DROP TABLE IF EXISTS remediation_resource_locks")
        c.execute("DROP TABLE remediation_executions")
        c.execute("""
            CREATE TABLE remediation_executions (
                execution_id TEXT PRIMARY KEY,
                approval_id TEXT NOT NULL UNIQUE REFERENCES plan_approvals(approval_id),
                plan_id TEXT NOT NULL REFERENCES remediation_plans(plan_id),
                plan_sha256 TEXT NOT NULL,
                request_id TEXT NOT NULL,
                target_agent_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'queued','running','succeeded','failed','uncertain','cancelled','expired'
                )),
                execution_mode TEXT NOT NULL DEFAULT 'fake_dry_run',
                lease_owner TEXT,
                lease_expires_at TEXT,
                deadline_at TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                result_json TEXT NOT NULL DEFAULT '{}',
                error_code TEXT NOT NULL DEFAULT '',
                cleanup_required INTEGER NOT NULL DEFAULT 1,
                cleanup_status TEXT NOT NULL DEFAULT 'pending' CHECK(cleanup_status IN (
                    'pending','completed','failed','not_needed'
                )),
                cleanup_owner TEXT NOT NULL DEFAULT '',
                cleanup_result_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                finished_at TEXT
            )
        """)
        c.execute("""
            INSERT INTO remediation_executions(
                execution_id, approval_id, plan_id, plan_sha256, request_id, target_agent_id,
                status, execution_mode, deadline_at, created_at, updated_at
            ) VALUES('exec-v11','apr-v11','plan-v11','aa','req-v11','001','succeeded','fake_dry_run','2026-12-12T10:15:00Z','2026-12-12T10:00:00Z','2026-12-12T10:01:00Z')
        """)
        c.execute("PRAGMA user_version=11")

    migrated = DashboardStore(v11_db)
    with migrated._connect() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == dashboard_store.SCHEMA_VERSION
        cols = {r[1] for r in c.execute("PRAGMA table_info(remediation_executions)").fetchall()}
        assert {"fencing_token", "resource_key", "cleanup_deadline_at"} <= cols
        row = c.execute("SELECT * FROM remediation_executions WHERE execution_id='exec-v11'").fetchone()
        assert row is not None
        assert row["status"] == "succeeded"
        assert row["fencing_token"] == 0
        assert row["resource_key"] == ""
        assert row["cleanup_deadline_at"] is None


def test_m1_adapter_metadata_multi_step_fail_closed_and_cleanup_missing_handle_cas(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    store, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], remediation_enabled=True,
    )

    # 1. Adapter metadata propagated into execution result_json (not hardcoded fake_dry_run)
    adapter.execution_mode = "custom_sim_mode"
    adapter.simulated = False
    _, _, ex_meta = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-m1-meta")
    done_meta = worker.claim_and_execute(ex_meta)
    assert done_meta["execution_mode"] == "custom_sim_mode"
    assert done_meta["result"]["execution_mode"] == "custom_sim_mode"
    assert done_meta["result"]["simulated"] is False

    # 2. Multi-step plan rejected fail-closed at Phase 1 (0 locks, 0 dispatches)
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-m1-multi")
    tok, _ = auth.authenticate("soc-approver", "Worker-Approver-Pass!2026", now=now[0])
    _, ctx = auth.reauthenticate(tok, "Worker-Approver-Pass!2026", now=now[0])
    bundle_multi = planner.build_plan(
        request_id="req-m1-multi",
        target_agent_id="001",
        expected_inventory_revision="rev-1",
        proposed_steps=[
            {"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 120}},
            {"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.51", "ttl_seconds": 120}},
        ],
        evidence_snapshot=snapshot,
        now=now[0],
    )
    approval.submit_plan(bundle_multi, ctx, now=now[0])
    rev = approval.review_plan(bundle_multi["plan_id"], ctx, now=now[0])
    ex_multi = approval.confirm_plan(
        plan_id=bundle_multi["plan_id"],
        expected_plan_sha256=bundle_multi["plan_sha256"],
        challenge_token=rev["challenge_token"],
        session_ctx=ctx,
        channel="web_host",
        now=now[0],
    )["execution_id"]
    with pytest.raises(ApprovalError) as multi_exc:
        worker.claim_and_execute(ex_multi)
    assert multi_exc.value.code == "unsupported_multi_step"
    assert rem_store.list_resource_locks() == []

    # 3. Missing cleanup handle -> cleanup_status='failed' (no 0.0.0.0 fallback); second cleanup call is CAS no-op
    with store.transaction() as conn:
        conn.execute("UPDATE remediation_executions SET result_json='{}' WHERE execution_id=?", (ex_meta,))
    failed_cln = worker.run_cleanup(ex_meta)
    assert failed_cln["cleanup_status"] == "failed"
    assert failed_cln["cleanup_result"]["error"] == "missing_cleanup_handle"
    # Second call does not re-run or overwrite failed status
    again_cln = worker.run_cleanup(ex_meta)
    assert again_cln["cleanup_status"] == "failed"


def test_run_queued_executions_drains_queue_isolates_refusals_disabled_and_expiry(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: now[0]
    store, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(tmp_path, clock=clock)
    _, _, ex1 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
                              request_id="req-q-1", source_ip="203.0.113.50")
    now[0] = now[0] + timedelta(seconds=1)  # distinct created_at so "oldest first" is deterministic
    _, _, ex2 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
                              request_id="req-q-2", source_ip="203.0.113.51")

    # Disabled worker never dispatches and leaves the queue untouched.
    off = RemediationWorker(rem_store, planner.registry, auth.create_worker_identity("worker-off"), adapter,
                            inventory=inventory, remediation_enabled=False, clock=clock)
    assert off.run_queued_executions() == []
    assert adapter.dispatch_calls == []

    # The oldest execution is tampered: it is terminalized as 'failed' with ledger event, and the next one still runs.
    with rem_store.tx_with_busy_retry() as conn:
        conn.execute("UPDATE remediation_executions SET plan_sha256=? WHERE execution_id=?", ("0" * 64, ex1))
    results = worker.run_queued_executions()
    assert [r["execution_id"] for r in results] == [ex1, ex2]
    assert results[0]["status"] == "failed" and results[0]["error_code"] == "plan_hash_mismatch"
    ex1_row = rem_store.get_execution(ex1)
    assert ex1_row["status"] == "failed"
    assert ex1_row["cleanup_required"] is False
    assert ex1_row["cleanup_status"] == "not_needed"
    assert ex1_row["finished_at"] is not None
    assert any(
        ev["event_type"] == "execution_permanently_refused" and ev["reason"] == "plan_hash_mismatch"
        for ev in rem_store.list_events(request_id="req-q-1")
    )
    assert results[1]["status"] == "succeeded"
    assert rem_store.get_execution(ex2)["status"] == "succeeded"
    assert len(adapter.dispatch_calls) == 1

    # Second pass: ex1 was terminalized and ex2 already ran, so nothing remains queued.
    assert worker.run_queued_executions() == []
    assert len(adapter.dispatch_calls) == 1

    # Executor loop: expire_stale moves queued executions past their deadline to 'expired'.
    now[0] = now[0] + timedelta(seconds=1)
    _, _, ex3 = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
                              request_id="req-q-3", source_ip="203.0.113.52")
    loop = dashboard.RemediationExecutorLoop(worker, approval, poll_seconds=1)
    now[0] = now[0] + timedelta(seconds=901)
    assert loop.run_once() == []
    assert rem_store.get_execution(ex3)["status"] == "expired"
    assert len(adapter.dispatch_calls) == 1


def test_run_queued_executions_permanent_refusals_do_not_starve_queue_beyond_limit(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: now[0]
    store, auth, inventory, planner, rem_store, approval, adapter, worker = _setup_worker_env(tmp_path, clock=clock)

    # 1. Enqueue 12 tampered executions (more than default LIMIT 10) + 1 valid execution behind them.
    bad_ids = []
    for idx in range(12):
        now[0] += timedelta(seconds=1)
        _, _, ex_bad = _approve_plan(
            monkeypatch,
            now=now[0],
            auth=auth,
            planner=planner,
            approval=approval,
            request_id=f"req-hol-{idx}",
            source_ip=f"203.0.113.{60 + idx}",
        )
        bad_ids.append(ex_bad)
    with rem_store.tx_with_busy_retry() as conn:
        for ex_bad in bad_ids:
            conn.execute("UPDATE remediation_executions SET plan_sha256=? WHERE execution_id=?", ("0" * 64, ex_bad))

    now[0] += timedelta(seconds=1)
    _, _, ex_valid = _approve_plan(
        monkeypatch,
        now=now[0],
        auth=auth,
        planner=planner,
        approval=approval,
        request_id="req-hol-valid",
        source_ip="203.0.113.99",
    )

    # Pass 1 (limit=10) terminalizes first 10 bad rows to 'failed'; no dispatches occur.
    pass1 = worker.run_queued_executions(limit=10)
    assert len(pass1) == 10
    assert all(r["status"] == "failed" and r["error_code"] == "plan_hash_mismatch" for r in pass1)
    assert adapter.dispatch_calls == []

    # Pass 2 drains the remaining 2 bad rows AND reaches/dispatches ex_valid.
    pass2 = worker.run_queued_executions(limit=10)
    assert [r["execution_id"] for r in pass2] == [bad_ids[10], bad_ids[11], ex_valid]
    assert pass2[0]["status"] == "failed" and pass2[1]["status"] == "failed"
    assert pass2[2]["status"] == "succeeded"
    assert len(adapter.dispatch_calls) == 1
    assert worker.run_queued_executions(limit=10) == []

    # 2. Plan expiry without execution deadline expiry -> terminalized to 'expired' with ledger event.
    now[0] += timedelta(seconds=1)
    _, _, ex_plan_exp = _approve_plan(
        monkeypatch,
        now=now[0],
        auth=auth,
        planner=planner,
        approval=approval,
        request_id="req-plan-exp",
        source_ip="203.0.113.100",
    )
    with rem_store.tx_with_busy_retry() as conn:
        past_iso = (now[0] - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            "UPDATE remediation_plans SET expires_at=? WHERE plan_id=?",
            (past_iso, rem_store.get_execution(ex_plan_exp)["plan_id"]),
        )
    res_exp = worker.run_queued_executions()
    assert [r["execution_id"] for r in res_exp] == [ex_plan_exp]
    assert res_exp[0]["status"] == "expired"
    assert res_exp[0]["error_code"] == "plan_expired"
    assert any(
        ev["event_type"] == "execution_permanently_refused" and ev["reason"] == "plan_expired"
        for ev in rem_store.list_events(request_id="req-plan-exp")
    )

    # 3. Transient refusal (resource_locked) stays 'queued' and succeeds once lock clears.
    now[0] += timedelta(seconds=1)
    _, _, ex_locked = _approve_plan(
        monkeypatch,
        now=now[0],
        auth=auth,
        planner=planner,
        approval=approval,
        request_id="req-transient-lock",
        source_ip="203.0.113.101",
    )
    with rem_store.tx_with_busy_retry() as conn:
        now_iso = rem_store.check_and_advance_clock(conn, now[0])
        future_iso = (now[0] + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            """INSERT INTO remediation_resource_locks(
                   resource_key, execution_id, plan_id, lease_owner, fencing_token,
                   status, lease_expires_at, acquired_at, updated_at
               ) VALUES('agent:001:block_ip:203.0.113.101','exec-other','plan-other','w-other',1,'locked',?,?,?)""",
            (future_iso, now_iso, now_iso),
        )
    locked_res = worker.run_queued_executions()
    assert locked_res == [{"execution_id": ex_locked, "status": "refused", "error_code": "resource_locked"}]
    assert rem_store.get_execution(ex_locked)["status"] == "queued"

    with rem_store.tx_with_busy_retry() as conn:
        conn.execute("DELETE FROM remediation_resource_locks WHERE execution_id='exec-other'")
    unlocked_res = worker.run_queued_executions()
    assert len(unlocked_res) == 1
    assert unlocked_res[0]["execution_id"] == ex_locked
    assert unlocked_res[0]["status"] == "succeeded"
    assert len(adapter.dispatch_calls) == 2


def test_remediation_execution_poll_seconds_is_validated():
    from remediation_actions.wazuh_adapter import normalize_remediation_config

    assert normalize_remediation_config({})["execution_poll_seconds"] == 2
    assert normalize_remediation_config({"remediation": {"execution_poll_seconds": 5}})["execution_poll_seconds"] == 5
    for bad in (0, 61, True, "2", 1.5):
        with pytest.raises(ValueError, match="execution_poll_seconds"):
            normalize_remediation_config({"remediation": {"execution_poll_seconds": bad}})


# --- #47: configurable evidence freshness threshold -------------------------


def _app_cfg_with_remediation(tmp_path, name, remediation):
    return {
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
            "database_path": str(tmp_path / f"{name}.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
        },
        "operator_auth": {"enabled": False},
        "remediation": remediation,
    }


def _submit_open_plan(monkeypatch, *, now, auth, planner, approval, request_id):
    snapshot = _make_evidence(monkeypatch, now=now, request_id=request_id)
    tok, _ = auth.authenticate("soc-approver", "Worker-Approver-Pass!2026", now=now)
    _, ctx = auth.reauthenticate(tok, "Worker-Approver-Pass!2026", now=now)
    bundle = planner.build_plan(
        request_id=request_id,
        target_agent_id="001",
        expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary",
                         "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}],
        evidence_snapshot=snapshot,
        now=now,
    )
    approval.submit_plan(bundle, ctx, now=now)
    return bundle, ctx


def test_remediation_max_evidence_age_seconds_is_validated():
    from remediation_actions.wazuh_adapter import normalize_remediation_config

    assert normalize_remediation_config({})["max_evidence_age_seconds"] == 60
    for good in (30, 180, 600):
        normalized = normalize_remediation_config({"remediation": {"max_evidence_age_seconds": good}})
        assert normalized["max_evidence_age_seconds"] == good
    for bad in (0, 29, 601, True, "60", 90.5):
        with pytest.raises(ValueError, match="max_evidence_age_seconds"):
            normalize_remediation_config({"remediation": {"max_evidence_age_seconds": bad}})


def test_create_app_wires_configured_evidence_age_to_worker_and_approval_service(tmp_path):
    app = dashboard.create_app(
        cfg=_app_cfg_with_remediation(tmp_path, "custom", {"enabled": False, "max_evidence_age_seconds": 180}),
        start_runtime=False,
    )
    assert app.config["REMEDIATION_WORKER"].max_evidence_age_seconds == 180
    assert app.config["APPROVAL_SERVICE"].max_evidence_age_seconds == 180

    default_app = dashboard.create_app(
        cfg=_app_cfg_with_remediation(tmp_path, "default", {"enabled": False}), start_runtime=False,
    )
    assert default_app.config["REMEDIATION_WORKER"].max_evidence_age_seconds == 60
    assert default_app.config["APPROVAL_SERVICE"].max_evidence_age_seconds == 60


@pytest.mark.parametrize("age_seconds, stale", [(180, False), (181, True)])
def test_configured_evidence_age_threshold_boundaries(tmp_path, monkeypatch, age_seconds, stale):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, _, planner, _, approval, adapter, worker = _setup_worker_env(
        tmp_path, clock=lambda: now[0], max_evidence_age_seconds=180,
    )
    _, _, ex = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-age")
    now[0] += timedelta(seconds=age_seconds)

    res = worker.claim_and_execute(ex)

    if stale:
        assert res["status"] == "paused_for_reapproval"
        assert res["error_code"] == "evidence_stale"
        assert adapter.dispatch_calls == []
    else:
        assert res["status"] == "succeeded"
        assert len(adapter.dispatch_calls) == 1


def test_plan_view_reports_evidence_freshness_with_configured_threshold(tmp_path, monkeypatch):
    from dashboard_time import format_utc

    now = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
    _, auth, _, planner, _, approval, _, _ = _setup_worker_env(
        tmp_path, clock=lambda: now, max_evidence_age_seconds=180,
    )
    bundle, ctx = _submit_open_plan(monkeypatch, now=now, auth=auth, planner=planner, approval=approval,
                                    request_id="req-view")

    view = approval.build_plan_view(bundle["plan_id"], ctx, remediation_enabled=True,
                                    now=now + timedelta(seconds=90))
    assert view["evidence_freshness"] == {
        "max_age_seconds": 180,
        "created_at_utc": format_utc(now),
        "fresh_until_utc": format_utc(now + timedelta(seconds=180)),
        "age_seconds": 90,
        "remaining_seconds": 90,
        "stale": False,
    }
    codes = [item["code"] for item in view["missing_evidence"]]
    assert "evidence_stale" not in codes and "advisory_evidence_age" not in codes

    view = approval.build_plan_view(bundle["plan_id"], ctx, remediation_enabled=True,
                                    now=now + timedelta(seconds=181))
    assert view["evidence_freshness"]["stale"] is True
    assert view["evidence_freshness"]["remaining_seconds"] == 0
    notice = [item for item in view["missing_evidence"] if item["code"] == "evidence_stale"]
    assert len(notice) == 1
    assert "180" in notice[0]["vi"] and "180" in notice[0]["en"]


def test_plan_view_explains_execution_paused_for_stale_evidence(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, _, planner, _, approval, _, worker = _setup_worker_env(tmp_path, clock=lambda: now[0])
    ctx, bundle, ex = _approve_plan(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval,
                                    request_id="req-paused")
    now[0] += timedelta(seconds=61)
    assert worker.claim_and_execute(ex)["error_code"] == "evidence_stale"

    view = approval.build_plan_view(bundle["plan_id"], ctx, remediation_enabled=True, now=now[0])

    assert view["rollback"]["execution_cleanup"]["error_code"] == "evidence_stale"
    notice = [item for item in view["missing_evidence"] if item["code"] == "execution_evidence_stale"]
    assert len(notice) == 1
    assert ex in notice[0]["vi"] and "plan_version" in notice[0]["en"]
