from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

import dashboard_store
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


def _make_v9_db(db_path):
    """Build an authentic schema v9 database populated with legacy job/review/delivery rows."""
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE jobs (
            id INTEGER PRIMARY KEY,
            job_type TEXT NOT NULL CHECK(job_type IN ('manual_window','scheduled_window','group','alert')),
            status TEXT NOT NULL CHECK(status IN ('pending','running','succeeded','partial','failed','cancelled')),
            phase TEXT NOT NULL DEFAULT 'queued',
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            model TEXT NOT NULL,
            analysis_version TEXT NOT NULL,
            language TEXT NOT NULL DEFAULT 'vi' CHECK(language IN ('vi','en')),
            delivery_channel TEXT NOT NULL DEFAULT 'none' CHECK(delivery_channel IN ('none','telegram','gmail')),
            llm_params_json TEXT NOT NULL DEFAULT '{}',
            correlation_json TEXT NOT NULL DEFAULT '{}',
            analysis_kind TEXT NOT NULL DEFAULT 'window' CHECK(analysis_kind IN ('window','attack_chain')),
            attack_chain INTEGER NOT NULL DEFAULT 0,
            attack_chain_seconds INTEGER NOT NULL DEFAULT 0,
            parent_job_id INTEGER,
            analysis_mode TEXT NOT NULL DEFAULT 'full' CHECK(analysis_mode IN ('full','aggregate')),
            metrics_json TEXT NOT NULL DEFAULT '{}',
            timeline_json TEXT NOT NULL DEFAULT '[]',
            schedule_generation INTEGER,
            progress_current INTEGER NOT NULL DEFAULT 0,
            progress_total INTEGER NOT NULL DEFAULT 0,
            retry_count INTEGER NOT NULL DEFAULT 0,
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            UNIQUE(schedule_generation, window_start, window_end, model, analysis_version)
        );
        CREATE TABLE job_alerts (
            id INTEGER PRIMARY KEY,
            job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            index_name TEXT NOT NULL,
            document_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_level REAL NOT NULL,
            description TEXT NOT NULL,
            agent TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            group_key TEXT NOT NULL,
            UNIQUE(job_id, index_name, document_id)
        );
        CREATE TABLE job_groups (
            id INTEGER PRIMARY KEY,
            job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            group_key TEXT NOT NULL,
            group_json TEXT NOT NULL,
            UNIQUE(job_id, group_key)
        );
        CREATE TABLE analysis_results (
            id INTEGER PRIMARY KEY,
            job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            scope TEXT NOT NULL CHECK(scope IN ('window','group','alert')),
            scope_key TEXT NOT NULL,
            result_json TEXT NOT NULL,
            coverage_json TEXT NOT NULL DEFAULT '{}',
            warnings_json TEXT NOT NULL DEFAULT '[]',
            provenance_json TEXT NOT NULL DEFAULT '{}',
            latency_s REAL NOT NULL DEFAULT 0,
            revision INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE(job_id, scope, scope_key, revision)
        );
        CREATE TABLE schedule (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            enabled INTEGER NOT NULL DEFAULT 0,
            generation INTEGER NOT NULL DEFAULT 0,
            interval_seconds INTEGER NOT NULL DEFAULT 300,
            model TEXT NOT NULL DEFAULT '',
            language TEXT NOT NULL DEFAULT 'vi' CHECK(language IN ('vi','en')),
            delivery_channel TEXT NOT NULL DEFAULT 'none' CHECK(delivery_channel IN ('none','telegram','gmail')),
            llm_params_json TEXT NOT NULL DEFAULT '{}',
            attack_chain INTEGER NOT NULL DEFAULT 0,
            attack_chain_seconds INTEGER NOT NULL DEFAULT 0,
            next_window_start TEXT,
            ingest_delay_seconds INTEGER NOT NULL DEFAULT 120,
            max_catchup_windows INTEGER NOT NULL DEFAULT 24,
            state TEXT NOT NULL DEFAULT 'idle',
            error TEXT NOT NULL DEFAULT '',
            gap_windows INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE job_review_events (
            id INTEGER PRIMARY KEY,
            job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            tags_json TEXT NOT NULL DEFAULT '[]',
            note TEXT NOT NULL DEFAULT '',
            actor TEXT NOT NULL DEFAULT 'local_analyst',
            created_at TEXT NOT NULL
        );
        CREATE TABLE report_deliveries (
            id INTEGER PRIMARY KEY,
            job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            channel TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempt_count INTEGER NOT NULL DEFAULT 0,
            payload_sha256 TEXT NOT NULL DEFAULT '',
            provider_message_id TEXT NOT NULL DEFAULT '',
            error_code TEXT NOT NULL DEFAULT '',
            delivery_stage TEXT NOT NULL DEFAULT 'none',
            last_error_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            sent_at TEXT,
            UNIQUE(job_id, channel)
        );
        INSERT INTO schedule(singleton, model, updated_at) VALUES(1, 'qwen2.5:7b', '2026-12-10T00:00:00Z');
        INSERT INTO jobs(id, job_type, status, phase, window_start, window_end, model, analysis_version, created_at)
            VALUES(42, 'manual_window', 'succeeded', 'completed', '2026-12-10T00:00:00Z', '2026-12-10T01:00:00Z', 'qwen2.5:7b', 'v9', '2026-12-10T01:00:00Z');
        INSERT INTO job_review_events(job_id, status, severity, note, created_at)
            VALUES(42, 'acknowledged', 'medium', 'Legacy review note', '2026-12-10T01:05:00Z');
        INSERT INTO report_deliveries(job_id, channel, status, created_at, updated_at)
            VALUES(42, 'telegram', 'sent', '2026-12-10T01:06:00Z', '2026-12-10T01:06:05Z');
        PRAGMA user_version=9;
    """)
    conn.commit()
    conn.close()


def _make_evidence(monkeypatch, *, now, request_id="req-conc-1"):
    cfg = {
        "wazuh_indexer": {
            "host": "192.0.2.10", "port": 9200, "protocol": "https",
            "user": "reader", "password": "CHANGE_ME", "verify_ssl": False,
        }
    }
    inv = InvestigationService(cfg, now_fn=lambda: now)
    req = inv.create_request(
        agent_id="001", start_utc=now - timedelta(hours=1), end_utc=now,
        allowed_source_ips=["203.0.113.50"], allowed_usernames=["alice"],
        retention_earliest_utc=now - timedelta(days=35), request_id=request_id,
    )
    with monkeypatch.context() as mp:
        mp.setattr("investigation_service._indexer_json", lambda *_a, **_k: {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [{
                    "_index": "wazuh-alerts-4.x-2026.12.11",
                    "_id": "doc-conc-1",
                    "_source": {
                        "timestamp": "2026-12-11T09:50:00Z",
                        "rule": {"id": "5760", "level": 10, "description": "sshd brute force"},
                        "agent": {"id": "001", "name": "victim-ubuntu"},
                        "data": {"srcip": "203.0.113.50", "dstuser": "alice"},
                        "full_log": "Failed password for alice from 203.0.113.50",
                    },
                }],
            },
        })
        inv.execute_tool(req, "query_ssh_failures", {"source_ip": "203.0.113.50", "username": "alice"})
    return build_evidence_snapshot(req)


def test_v9_to_v11_migration_preserves_legacy_rows_and_blocks_newer_schema(tmp_path):
    db_path = tmp_path / "legacy_v9.db"
    _make_v9_db(db_path)

    migrated = DashboardStore(db_path)
    detail = migrated.get_job_detail(42)
    assert detail is not None
    assert detail["analysis_version"] == "v9"
    assert detail["review"]["note"] == "Legacy review note"
    assert detail["delivery"]["status"] == "sent"
    assert migrated.get_schedule()["model"] == "qwen2.5:7b"

    with migrated._connect() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == dashboard_store.SCHEMA_VERSION
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"operator_identities", "remediation_plans", "remediation_executions", "remediation_outbox"} <= tables

        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError, match="mới hơn app"):
        DashboardStore(db_path)


def test_concurrent_confirm_workers_and_grant_cas_produce_single_execution_and_survive_sqlite_busy(tmp_path, monkeypatch):
    now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "concurrent.db"
    store = DashboardStore(db_path)
    auth = OperatorAuthService(
        store, {"operator_auth": {"enabled": True}}, clock=lambda: now,
    )
    auth.bootstrap_operator(
        operator_id="op-1", username="approver",
        password_hash=hash_operator_password("Concurrency-Pass!2026"), role="approver",
    )
    tok, _ = auth.authenticate("approver", "Concurrency-Pass!2026")
    _, ctx = auth.reauthenticate(tok, "Concurrency-Pass!2026")

    planner = RemediationPlanner(
        AssetInventory([TargetAsset("a1", "001", "victim-ubuntu", "198.51.100.20", inventory_revision="rev-1")]),
        ProtectedNetworkPolicy(protected_ips=["192.0.2.10"]),
        ActionRegistry(),
        clock=lambda: now,
    )
    rem_store = RemediationStore(store, busy_retries=6, retry_delay_s=0.005)
    approval = ApprovalService(rem_store, auth, planner, clock=lambda: now)
    snapshot = _make_evidence(monkeypatch, now=now, request_id="req-conc-1")

    bundle = planner.build_plan(
        request_id="req-conc-1", target_agent_id="001", expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
        evidence_snapshot=snapshot,
    )
    approval.submit_plan(bundle, ctx)
    rev = approval.review_plan(bundle["plan_id"], ctx)

    # Race 4 concurrent confirm calls across channels -> exactly 1 approval & 1 execution created
    def try_confirm(idx):
        try:
            return ("ok", approval.confirm_plan(
                plan_id=bundle["plan_id"],
                expected_plan_sha256=bundle["plan_sha256"],
                challenge_token=rev["challenge_token"],
                session_ctx=ctx,
                channel="web" if idx % 2 == 0 else "telegram",
                channel_event_id=f"race-evt-{idx}",
            )["execution_id"])
        except (ApprovalError, OperatorAuthError) as exc:
            return ("err", exc.code)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(try_confirm, range(4)))

    winners = [r for r in results if r[0] == "ok"]
    assert len(winners) == 1
    exec_id = winners[0][1]
    assert len(rem_store.list_executions(plan_id=bundle["plan_id"])) == 1

    # Race 4 concurrent worker instances trying to execute the same queued execution
    workers = [
        FakeRemediationExecutor(rem_store, ActionRegistry(), auth.create_worker_identity(f"w-{i}"), clock=lambda: now)
        for i in range(4)
    ]

    def try_exec(worker):
        try:
            return ("ok", worker.claim_and_execute(exec_id)["execution_id"])
        except ApprovalError as exc:
            return ("err", exc.code)

    with ThreadPoolExecutor(max_workers=4) as pool:
        worker_results = list(pool.map(try_exec, workers))

    assert sum(1 for r in worker_results if r[0] == "ok") == 1
    assert sum(len(w.invocations) for w in workers) == 1

    # Race 4 concurrent dynamic grant usage claims on max_uses=1 -> exactly 1 succeeds
    binding = auth.create_mcp_binding(ctx, "req-conc-1")
    tar = approval.request_tool_access(
        binding=binding, tool_id="query_ssh_failures", scope={"agent_id": "001"}, reason="cas", evidence_refs=[],
    )
    grant = approval.decide_tool_access(
        access_request_id=tar["access_request_id"], decision="grant", session_ctx=ctx, max_uses=1,
    )["grant"]
    digests = {
        "schema_sha256": grant["schema_sha256"],
        "handler_sha256": grant["handler_sha256"],
        "policy_sha256": grant["policy_sha256"],
    }

    def try_claim(idx):
        try:
            approval.claim_tool_grant_usage(
                grant_id=grant["grant_id"], binding=binding, tool_id="query_ssh_failures",
                current_digests=digests, invocation_id=f"cas-inv-{idx}",
            )
            return "ok"
        except ApprovalError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=4) as pool:
        claim_results = list(pool.map(try_claim, range(4)))
    assert claim_results.count("ok") == 1

    # Explicit SQLITE_BUSY simulation -> tx_with_busy_retry retries cleanly
    calls = [0]
    orig_tx = store.transaction

    from contextlib import contextmanager

    @contextmanager
    def flaky_tx():
        calls[0] += 1
        if calls[0] <= 2:
            raise sqlite3.OperationalError("database is locked")
        with orig_tx() as conn:
            yield conn

    with monkeypatch.context() as mp:
        mp.setattr(store, "transaction", flaky_tx)
        with rem_store.tx_with_busy_retry() as conn:
            assert conn.execute("SELECT 1").fetchone()[0] == 1
    assert calls[0] == 3


def test_backup_restore_enters_recovery_revokes_active_tokens_and_prevents_replay(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]
    store = DashboardStore(tmp_path / "dashboard.db")
    auth = OperatorAuthService(store, {"operator_auth": {"enabled": True}}, clock=lambda: now[0])
    auth.bootstrap_operator(
        operator_id="op-1", username="approver",
        password_hash=hash_operator_password("Restore-Strong-Pass!2026"), role="approver",
    )
    tok1, _ = auth.authenticate("approver", "Restore-Strong-Pass!2026")
    tok2, ctx = auth.reauthenticate(tok1, "Restore-Strong-Pass!2026")

    planner = RemediationPlanner(
        AssetInventory([TargetAsset("a1", "001", "victim-ubuntu", "198.51.100.20", inventory_revision="rev-1")]),
        ProtectedNetworkPolicy(protected_ips=["192.0.2.10"]),
        ActionRegistry(),
        clock=lambda: now[0],
    )
    rem_store = RemediationStore(store)
    approval = ApprovalService(rem_store, auth, planner, clock=lambda: now[0])
    snapshot = _make_evidence(monkeypatch, now=now[0], request_id="req-restore-1")

    bundle = planner.build_plan(
        request_id="req-restore-1", target_agent_id="001", expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50"}}],
        evidence_snapshot=snapshot,
    )
    approval.submit_plan(bundle, ctx)
    rev = approval.review_plan(bundle["plan_id"], ctx)

    binding = auth.create_mcp_binding(ctx, "req-restore-1")
    tar = approval.request_tool_access(
        binding=binding, tool_id="query_ssh_failures", scope={"agent_id": "001"}, reason="backup test", evidence_refs=[],
    )
    grant = approval.decide_tool_access(
        access_request_id=tar["access_request_id"], decision="grant", session_ctx=ctx, max_uses=2,
    )["grant"]

    # Snapshot BEFORE confirm while session, challenge & grant are active
    backup = store.create_retention_backup(filename="pre-restore-snapshot.db")

    # Approve & run in real time after backup
    conf = approval.confirm_plan(
        plan_id=bundle["plan_id"], expected_plan_sha256=bundle["plan_sha256"],
        challenge_token=rev["challenge_token"], session_ctx=ctx,
    )
    assert conf["status"] == "approved"

    # Restore pre-confirm snapshot -> active session, challenge, & grant MUST be revoked and recovery_required=True!
    store.restore_retention_backup(backup["filename"])
    state = rem_store.get_runtime_state()
    assert state["recovery_required"] is True
    assert state["recovery_reason"] == "db_restored"

    with pytest.raises(OperatorAuthError) as sess_exc:
        auth.verify_session(tok2)
    assert sess_exc.value.code == "session_revoked"

    assert rem_store.get_tool_grant(grant["grant_id"])["status"] == "revoked"

    # New login cannot confirm/review or reuse old challenge until explicit step-up reconcile_recovery!
    tok3, _ = auth.authenticate("approver", "Restore-Strong-Pass!2026")
    _, fresh_ctx = auth.reauthenticate(tok3, "Restore-Strong-Pass!2026")
    with pytest.raises(ApprovalError) as rec_exc:
        approval.confirm_plan(
            plan_id=bundle["plan_id"], expected_plan_sha256=bundle["plan_sha256"],
            challenge_token=rev["challenge_token"], session_ctx=fresh_ctx,
        )
    assert rec_exc.value.code == "recovery_required"

    # After step-up reconcile_recovery, old revoked challenge still cannot be replayed
    approval.reconcile_recovery(fresh_ctx, note="verified_clean")
    assert rem_store.get_runtime_state()["recovery_required"] is False
    with pytest.raises(ApprovalError) as stale_chg:
        approval.confirm_plan(
            plan_id=bundle["plan_id"], expected_plan_sha256=bundle["plan_sha256"],
            challenge_token=rev["challenge_token"], session_ctx=fresh_ctx,
        )
    assert stale_chg.value.code == "challenge_consumed"
