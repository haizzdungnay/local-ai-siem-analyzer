"""Contract, fault-injection, ownership & packaging tests for R4.2 / #22 WazuhBlockIpAdapter."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest
import requests

import dashboard
from approval_service import ApprovalService
from dashboard_store import DashboardStore
from investigation_service import InvestigationService, build_evidence_snapshot
from operator_auth import OperatorAuthService, hash_operator_password
from remediation_actions import (
    ActionRegistry,
    SshEndpointProbe,
    WazuhBlockIpAdapter,
    normalize_remediation_config,
)
from remediation_planner import (
    AssetInventory,
    ProtectedNetworkPolicy,
    RemediationPlanner,
    TargetAsset,
)
from remediation_store import RemediationStore
from remediation_worker import RemediationWorker


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "wazuh_active_response"
    / "wazuh-active-response-block-ip-temp.sh"
)


class _FakeResponse:
    def __init__(self, status_code: int, json_data: dict):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return copy.deepcopy(self._json)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeWazuhManagerServer:
    """In-memory Wazuh Manager :55000 mock enforcing JWT auth and single-agent AR dispatch."""

    def __init__(self, firewall: "FakeLinuxFirewallProbe"):
        self.firewall = firewall
        self.api_version = "v4.9.0"
        self.agents = {
            "001": {
                "id": "001",
                "name": "victim-ubuntu",
                "ip": "198.51.100.20",
                "status": "active",
                "os": {"platform": "ubuntu", "name": "Ubuntu", "version": "22.04"},
            }
        }
        self.requests_log: list[dict] = []
        self.fail_ar_connect: bool = False
        self.connect_timeout_on_ar: bool = False
        self.connection_refused_on_ar: bool = False
        self.connection_error_after_send: bool = False
        self.timeout_after_ar_apply: bool = False
        self.http_error_on_ar: int | None = None
        self.fail_delete_ar: bool = False
        self.zero_affected_on_delete: bool = False

    def request(self, method: str, url: str, **kwargs):
        self.requests_log.append({"method": method, "url": url, "params": kwargs.get("params"), "json": kwargs.get("json")})
        if url.endswith("/security/user/authenticate"):
            return _FakeResponse(200, {"data": {"token": "fake-jwt-token"}, "error": 0})

        if url.endswith("/"):
            return _FakeResponse(200, {"data": {"api_version": self.api_version}, "error": 0})

        if url.endswith("/agents"):
            aid = (kwargs.get("params") or {}).get("agents_list")
            items = [self.agents[aid]] if aid in self.agents else []
            return _FakeResponse(200, {"data": {"affected_items": items, "total_affected_items": len(items)}, "error": 0})

        if url.endswith("/active-response"):
            if self.connect_timeout_on_ar:
                raise requests.ConnectTimeout("mock connect timeout before send")
            if self.connection_refused_on_ar:
                raise ConnectionRefusedError("mock connection refused before send")
            if self.fail_ar_connect:
                raise requests.ConnectionError("mock manager connection refused")
            if self.http_error_on_ar is not None:
                return _FakeResponse(self.http_error_on_ar, {"error": 1, "message": "rejected"})
            aid = (kwargs.get("params") or {}).get("agents_list")
            body = kwargs.get("json") or {}
            assert "custom" not in body, "Wazuh 4.9 PUT /active-response rejects unsupported 'custom' field"
            cmd = str(body.get("command") or "")
            assert cmd == "!wazuh-active-response-block-ip-temp", "Wazuh 4.9 custom AR script requires '!' command prefix"
            data = ((body.get("alert") or {}).get("data")) or {}
            op = str(data.get("operation") or "").strip().lower()
            if op == "add":
                self.firewall.apply_rule(
                    execution_id=str(data["execution_id"]),
                    rule_handle=str(data["rule_handle"]),
                    target_agent_id=str(aid),
                    source_ip=str(data["srcip"]),
                    ttl_seconds=int(data["ttl_seconds"]),
                )
                if self.connection_error_after_send:
                    raise requests.ConnectionError("RemoteDisconnected('Remote end closed connection without response')")
                if self.timeout_after_ar_apply:
                    raise requests.ReadTimeout("mock timeout after manager forwarded AR")
                return _FakeResponse(200, {"data": {"affected_items": [aid], "total_affected_items": 1}, "error": 0})
            if op == "delete":
                if self.fail_delete_ar:
                    return _FakeResponse(500, {"error": 1, "message": "delete_failed"})
                if self.zero_affected_on_delete:
                    return _FakeResponse(200, {"data": {"affected_items": [], "total_affected_items": 0}, "error": 0})
                self.firewall.delete_rule(
                    execution_id=str(data["execution_id"]),
                    rule_handle=str(data["rule_handle"]),
                )
                return _FakeResponse(200, {"data": {"affected_items": [aid], "total_affected_items": 1}, "error": 0})

        return _FakeResponse(404, {"error": 1})


class FakeLinuxFirewallProbe:
    """In-memory endpoint firewall state & controlled traffic/admin probe."""

    def __init__(self):
        self.rules: dict[str, dict] = {}
        self.apply_count: int = 0
        self.admin_reachable: bool = True
        self.traffic_actually_blocked: bool = True
        self.probe_unavailable: bool = False
        self.clock_epoch: int = 1_765_533_600

    def apply_rule(self, *, execution_id: str, rule_handle: str, target_agent_id: str, source_ip: str, ttl_seconds: int):
        self.apply_count += 1
        if rule_handle in self.rules:
            # Idempotent callback: NEVER duplicate rule and NEVER reset original TTL!
            return
        self.rules[rule_handle] = {
            "rule_handle": rule_handle,
            "owner_execution_id": execution_id,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
            "ttl_seconds": ttl_seconds,
            "expires_at_epoch": self.clock_epoch + ttl_seconds,
        }

    def delete_rule(self, *, execution_id: str, rule_handle: str):
        rule = self.rules.get(rule_handle)
        if rule and rule["owner_execution_id"] == execution_id:
            del self.rules[rule_handle]

    def probe(self, *, action: str, execution_id: str, resource_handle: str, target_agent_id: str, source_ip: str) -> dict:
        if self.probe_unavailable:
            return {"state": "unknown", "reason": "endpoint_probe_unreachable"}
        if action == "preflight":
            return {
                "admin_reachable": self.admin_reachable,
                "preexisting_rule_present": any(r["source_ip"] == source_ip for r in self.rules.values()),
            }
        if action == "verify":
            rule = self.rules.get(resource_handle)
            return {
                "rule_present": rule is not None,
                "owner_execution_id": rule["owner_execution_id"] if rule else "",
                "blocked_traffic": bool(rule is not None and self.traffic_actually_blocked),
                "admin_reachable": self.admin_reachable,
            }
        if action == "observe":
            rule = self.rules.get(resource_handle)
            if rule is not None:
                return {
                    "state": "applied",
                    "rule_handle": resource_handle,
                    "owner_execution_id": rule["owner_execution_id"],
                    "source_ip": rule["source_ip"],
                }
            return {"state": "absent", "rule_handle": resource_handle}
        return {"state": "unknown"}


def _make_evidence(monkeypatch, *, now, agent_id="001", request_id="req-wz-1", source_ip="203.0.113.50"):
    cfg = {
        "wazuh_indexer": {
            "host": "192.0.2.10", "port": 9200, "protocol": "https",
            "user": "reader", "password": "CHANGE_ME", "verify_ssl": False,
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


def _setup_wazuh_worker(tmp_path, *, clock=None, firewall=None, server=None, endpoint_probe=None, wazuh_password="mock-wazuh-test-token"):
    now_fn = clock or (lambda: datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc))
    fw = firewall or FakeLinuxFirewallProbe()
    srv = server or FakeWazuhManagerServer(fw)
    store = DashboardStore(tmp_path / "wazuh_worker.db")
    auth = OperatorAuthService(store, {"operator_auth": {"enabled": True}}, clock=now_fn)
    auth.bootstrap_operator(
        operator_id="op-app",
        username="soc-approver",
        password_hash=hash_operator_password("Wazuh-Approver-Pass!2026"),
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
    net_policy = ProtectedNetworkPolicy(
        protected_ips=["192.0.2.10", "192.0.2.1", "198.51.100.1"],
        protected_cidrs=["10.255.0.0/16"],
    )
    registry = ActionRegistry()
    planner = RemediationPlanner(inventory, net_policy, registry, clock=now_fn)
    rem_store = RemediationStore(store)
    approval = ApprovalService(rem_store, auth, planner, registry, execution_mode="wazuh_active_response", clock=now_fn)
    wazuh_cfg = {
        "host": "192.0.2.10",
        "port": 55000,
        "protocol": "https",
        "user": "wazuh-wui",
        "password": wazuh_password,
        "verify_ssl": False,
        "timeout": 10,
    }
    adapter = WazuhBlockIpAdapter(
        wazuh_cfg,
        allowed_live_agent_ids=["001"],
        network_policy=net_policy,
        inventory=inventory,
        nat_shared_source_ips=["203.0.113.200"],
        min_wazuh_version="4.7.0",
        http_request=srv.request,
        endpoint_probe=endpoint_probe if endpoint_probe is not None else fw.probe,
    )
    worker = RemediationWorker(
        rem_store,
        registry,
        auth.create_worker_identity("wazuh-worker-1"),
        adapter,
        inventory=inventory,
        remediation_enabled=True,
        clock=now_fn,
    )
    return store, auth, planner, rem_store, approval, adapter, worker, fw, srv


def _approve(monkeypatch, *, now, auth, planner, approval, request_id="req-wz-1", source_ip="203.0.113.50", ttl=300):
    snapshot = _make_evidence(monkeypatch, now=now, request_id=request_id, source_ip=source_ip)
    tok, _ = auth.authenticate("soc-approver", "Wazuh-Approver-Pass!2026", now=now)
    _, ctx = auth.reauthenticate(tok, "Wazuh-Approver-Pass!2026", now=now)
    bundle = planner.build_plan(
        request_id=request_id,
        target_agent_id="001",
        expected_inventory_revision="rev-1",
        proposed_steps=[{"action_id": "block_source_ip_temporary", "parameters": {"source_ip": source_ip, "ttl_seconds": ttl}}],
        evidence_snapshot=snapshot,
        now=now,
    )
    approval.submit_plan(bundle, ctx, now=now)
    rev = approval.review_plan(bundle["plan_id"], ctx, now=now)
    return approval.confirm_plan(
        plan_id=bundle["plan_id"],
        expected_plan_sha256=bundle["plan_sha256"],
        challenge_token=rev["challenge_token"],
        session_ctx=ctx,
        channel="web_host",
        now=now,
    )["execution_id"]


def test_packaged_script_sha256_and_safety_guards():
    assert SCRIPT_PATH.is_file()
    raw = SCRIPT_PATH.read_bytes()
    assert b"\r" not in raw, "Packaged .sh script must use LF line endings"
    text = raw.decode("utf-8")
    assert "wazuh-ai-rem:" in text
    assert "iptables -F" not in text
    assert "--flush" not in text
    assert "invalid_ipv4" in text
    assert "--cleanup-expired" in text
    assert "--observe" in text

    expected_sha = hashlib.sha256(raw).hexdigest()
    catalog = ActionRegistry().unified_catalog()
    assert catalog["block_source_ip_temporary"]["script_sha256"] == expected_sha
    assert list(ActionRegistry().list_write_actions()) == [catalog["block_source_ip_temporary"]]

    bash_bin = shutil.which("bash")
    if bash_bin:
        probe = subprocess.run([bash_bin, "-c", "exit 0"], capture_output=True)
        if probe.returncode == 0:
            chk = subprocess.run([bash_bin, "-n"], input=raw, capture_output=True)
            assert chk.returncode == 0, chk.stderr.decode("utf-8", errors="replace")


def test_wazuh_adapter_config_and_preflight_blocks_disallowed_targets_drift_and_nat(tmp_path):
    # Config validation blocks 'all' or empty allowlist in live mode
    with pytest.raises(ValueError):
        normalize_remediation_config({"remediation": {"enabled": True, "execution_mode": "wazuh_active_response", "allowed_live_agent_ids": []}})
    with pytest.raises(ValueError):
        normalize_remediation_config({"remediation": {"enabled": True, "execution_mode": "wazuh_active_response", "allowed_live_agent_ids": ["all"]}})

    _, _, _, _, _, adapter, _, fw, srv = _setup_wazuh_worker(tmp_path)
    step = {"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}

    # 1. Agent outside allowlist / "all"
    for bad_agent in ("all", "*", "002"):
        pf = adapter.preflight(target_agent_id=bad_agent, expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20", step=step)
        assert not pf.ok and pf.reason == "agent_not_in_live_allowlist"
        dr = adapter.dispatch(execution_id="ex-1", dispatch_id="d-1", target_agent_id=bad_agent, step=step, idempotency_key="ik-1")
        assert dr.outcome == "not_sent"

    # 2. Disallowed action outside catalog
    pf_act = adapter.preflight(
        target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20",
        step={"action_id": "isolate_host", "parameters": {}},
    )
    assert not pf_act.ok and pf_act.reason == "action_not_allowed"

    # 3. Protected IPs & NAT-shared IP blocked
    for prot_ip in ("192.0.2.10", "192.0.2.1", "198.51.100.1", "198.51.100.20", "127.0.0.1", "10.255.1.5"):
        pf_ip = adapter.preflight(
            target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20",
            step={"action_id": "block_source_ip_temporary", "parameters": {"source_ip": prot_ip, "ttl_seconds": 300}},
        )
        assert not pf_ip.ok and pf_ip.reason == "protected_source_ip"

    pf_nat = adapter.preflight(
        target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20",
        step={"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.200", "ttl_seconds": 300}},
    )
    assert not pf_nat.ok and pf_nat.reason == "nat_shared_source_needs_review"

    # 4. Non-Linux, disconnected, IP drift, old Wazuh version
    srv.agents["001"]["os"] = {"platform": "windows", "name": "Windows 11"}
    assert adapter.preflight(target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20", step=step).reason == "non_linux_agent_unsupported"
    srv.agents["001"]["os"] = {"platform": "ubuntu", "name": "Ubuntu"}

    srv.agents["001"]["status"] = "disconnected"
    assert adapter.preflight(target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20", step=step).reason == "agent_not_active"
    srv.agents["001"]["status"] = "active"

    srv.agents["001"]["ip"] = "198.51.100.99"
    pf_drift = adapter.preflight(target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20", step=step)
    assert not pf_drift.ok and pf_drift.state_drift and pf_drift.reason == "target_ip_drift"
    srv.agents["001"]["ip"] = "198.51.100.20"

    srv.api_version = "v4.3.0"
    assert adapter.preflight(target_agent_id="001", expected_inventory_revision="rev-1", expected_target_ip="198.51.100.20", step=step).reason == "wazuh_version_unsupported"
    srv.api_version = "v4.9.0"

    # 5. Unconfigured placeholder credential CHANGE_ME fails closed
    _, _, _, _, _, bad_cred_adapter, _, _, _ = _setup_wazuh_worker(tmp_path / "cred", wazuh_password="CHANGE_ME")
    dr_cred = bad_cred_adapter.dispatch(execution_id="ex-cred", dispatch_id="d-cred", target_agent_id="001", step=step, idempotency_key="ik-cred")
    assert dr_cred.outcome == "not_sent"
    assert dr_cred.error_code == "wazuh_credentials_unconfigured"


def test_wazuh_dispatch_accepted_is_not_verified_and_checks_admin_path_and_ownership(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, adapter, worker, fw, srv = _setup_wazuh_worker(
        tmp_path, clock=lambda: now[0],
    )
    # Pre-existing admin firewall rule must NEVER be adopted or deleted
    fw.rules["admin-manual-rule"] = {
        "rule_handle": "admin-manual-rule",
        "owner_execution_id": "manual-admin",
        "target_agent_id": "001",
        "source_ip": "198.51.100.88",
        "ttl_seconds": 9999,
        "expires_at_epoch": fw.clock_epoch + 9999,
    }

    # 1. Verify blocked_traffic=False -> worker MUST NOT mark succeeded (must mark uncertain)
    fw.traffic_actually_blocked = False
    ex1 = _approve(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-wz-vfail")
    res1 = worker.claim_and_execute(ex1)
    assert res1["status"] == "uncertain"
    assert res1["error_code"] == "traffic_not_blocked"

    # When probe reports traffic blocked & admin reachable, reconcile -> succeeded -> cleanup
    fw.traffic_actually_blocked = True
    rec1 = worker.reconcile_execution(ex1)
    assert rec1["status"] == "succeeded"
    assert rec1["execution_mode"] == "wazuh_active_response"
    assert rec1["result"]["simulated"] is False

    # 2. Idempotent repeated dispatch does NOT duplicate rule or reset TTL
    handle1 = res1["result"].get("steps", [{}])[0].get("resource_handle") if res1.get("result") else adapter.make_resource_handle(ex1, "001", "203.0.113.50")
    orig_exp = fw.rules[handle1]["expires_at_epoch"]
    fw.clock_epoch += 50
    dup_dr = adapter.dispatch(
        execution_id=ex1,
        dispatch_id="dsp-dup",
        target_agent_id="001",
        step={"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}},
        idempotency_key="ik-dup",
    )
    assert dup_dr.outcome == "accepted"
    assert fw.rules[handle1]["expires_at_epoch"] == orig_exp
    assert [r for r in fw.rules if r != "admin-manual-rule"] == [handle1]

    # Cleanup removes owned rule ONLY and preserves admin-manual-rule
    cln1 = worker.run_cleanup(ex1)
    assert cln1["cleanup_status"] == "completed"
    assert list(fw.rules.keys()) == ["admin-manual-rule"]

    # Wrong owner cleanup rejected
    bad_cln = adapter.cleanup(
        execution_id="exec-other",
        resource_handle="admin-manual-rule",
        target_agent_id="001",
        source_ip="198.51.100.88",
    )
    assert not bad_cln.ok and bad_cln.reason == "ownership_mismatch_preserved_existing_rule"
    assert "admin-manual-rule" in fw.rules

    # 3. Admin path degraded during verify -> uncertain (admin_path_degraded)
    ex2 = _approve(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-wz-adm", source_ip="203.0.113.51")

    def verify_only_admin_down(**kwargs):
        if kwargs.get("action") == "verify":
            return {"rule_present": True, "owner_execution_id": ex2, "blocked_traffic": True, "admin_reachable": False}
        return fw.probe(**kwargs)

    adapter.endpoint_probe = verify_only_admin_down
    res2 = worker.claim_and_execute(ex2)
    assert res2["status"] == "uncertain"
    assert res2["error_code"] == "admin_path_degraded"


def test_wazuh_timeout_reconcile_and_cleanup_failure_manual_recovery(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, adapter, worker, fw, srv = _setup_wazuh_worker(
        tmp_path, clock=lambda: now[0],
    )

    # Timeout after Manager forwarded AR -> uncertain & uncertain_hold -> observe reconciles applied (no blind retry)
    srv.timeout_after_ar_apply = True
    ex1 = _approve(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-wz-to")
    res1 = worker.claim_and_execute(ex1)
    assert res1["status"] == "uncertain"
    assert fw.apply_count == 1
    assert rem_store.list_resource_locks()[0]["status"] == "uncertain_hold"

    srv.timeout_after_ar_apply = False
    rec1 = worker.reconcile_execution(ex1)
    assert rec1["status"] == "succeeded"
    assert fw.apply_count == 1  # Zero blind retries!

    # Cleanup failure -> cleanup_status='failed' with handle-scoped manual recovery command (never iptables -F)
    srv.fail_delete_ar = True
    cln1 = worker.run_cleanup(ex1)
    assert cln1["cleanup_status"] == "failed"
    cmd = cln1["cleanup_result"]["rollbacks"][0]["details"]["manual_recovery_cmd"]
    assert f"wazuh-ai-rem:{ex1}:" in cmd
    assert "iptables -F" not in cmd

    # Unconfigured endpoint_probe -> verify & cleanup fail closed (cannot claim verified success from HTTP 200 alone)
    _, auth2, planner2, _, approval2, _, worker_no_probe, _, _ = _setup_wazuh_worker(
        tmp_path / "noprobe", clock=lambda: now[0], endpoint_probe=False,
    )
    # Explicitly pass endpoint_probe=None to test unconfigured probe
    worker_no_probe.adapter.endpoint_probe = None
    ex2 = _approve(monkeypatch, now=now[0], auth=auth2, planner=planner2, approval=approval2, request_id="req-wz-np")
    res2 = worker_no_probe.claim_and_execute(ex2)
    assert res2["status"] == "uncertain"
    assert res2["error_code"] == "endpoint_probe_unconfigured"

    # Cleanup with endpoint_probe=None MUST fail closed (never fake 'owned_rule_removed_and_verified')
    handle2 = worker_no_probe.adapter.make_resource_handle(ex2, "001", "203.0.113.50")
    cln_np = worker_no_probe.adapter.cleanup(
        execution_id=ex2,
        resource_handle=handle2,
        target_agent_id="001",
        source_ip="203.0.113.50",
    )
    assert cln_np.ok is False
    assert cln_np.reason == "cleanup_verification_unconfigured"
    assert cln_np.details["verified"] is False
    assert "shlex.split" in cln_np.details["manual_recovery_cmd"]
    assert "iptables -F" not in cln_np.details["manual_recovery_cmd"]
    assert "xargs" not in cln_np.details["manual_recovery_cmd"]

    # Cleanup with total_affected_items == 0 MUST fail closed
    _, _, _, _, _, adapter_zero, _, fw_zero, srv_zero = _setup_wazuh_worker(
        tmp_path / "zeroaff", clock=lambda: now[0],
    )
    fw_zero.apply_rule(
        execution_id="ex-zero",
        rule_handle=adapter_zero.make_resource_handle("ex-zero", "001", "203.0.113.50"),
        target_agent_id="001",
        source_ip="203.0.113.50",
        ttl_seconds=300,
    )
    srv_zero.zero_affected_on_delete = True
    cln_zero = adapter_zero.cleanup(
        execution_id="ex-zero",
        resource_handle=adapter_zero.make_resource_handle("ex-zero", "001", "203.0.113.50"),
        target_agent_id="001",
        source_ip="203.0.113.50",
    )
    assert cln_zero.ok is False
    assert cln_zero.reason == "wazuh_no_agent_affected"


def test_dashboard_factory_wires_wazuh_adapter_only_when_explicitly_opted_in(tmp_path):
    base_cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 5},
        "wazuh": {
            "host": "192.0.2.10", "port": 55000, "protocol": "https",
            "user": "wazuh-wui", "password": "CHANGE_ME", "verify_ssl": False,
        },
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
            "database_path": str(tmp_path / "dash_default.db"),
            "allowed_models": ["qwen2.5:3b"],
        },
    }
    app_default = dashboard.create_app(cfg=copy.deepcopy(base_cfg), start_runtime=False)
    assert app_default.config["REMEDIATION_WORKER"].adapter.execution_mode == "fake_dry_run"
    assert app_default.config["REMEDIATION_MAINTENANCE"] is None

    live_cfg = copy.deepcopy(base_cfg)
    live_cfg["dashboard"]["database_path"] = str(tmp_path / "dash_wazuh.db")
    live_cfg["operator_auth"] = {
        "enabled": True,
        "bootstrap_operator": {
            "operator_id": "op-1", "username": "soc-admin", "role": "approver",
            "password_hash": hash_operator_password("Dash-Wazuh-Pass!2026"),
        },
    }
    live_cfg["remediation"] = {
        "enabled": True,
        "execution_mode": "wazuh_active_response",
        "allowed_live_agent_ids": ["001"],
        "inventory": [{
            "asset_id": "asset-001", "agent_id": "001",
            "hostname": "victim-ubuntu", "ip_address": "198.51.100.20",
            "inventory_revision": "rev-1",
        }],
    }
    app_wazuh = dashboard.create_app(cfg=live_cfg, start_runtime=False)
    assert isinstance(app_wazuh.config["REMEDIATION_WORKER"].adapter, WazuhBlockIpAdapter)
    assert app_wazuh.config["REMEDIATION_WORKER"].adapter.endpoint_probe is None
    assert app_wazuh.config["APPROVAL_SERVICE"].execution_mode == "wazuh_active_response"

    client = app_wazuh.test_client()
    client.post("/api/auth/login", json={"username": "soc-admin", "password": "Dash-Wazuh-Pass!2026"})
    status = client.get("/api/remediation/status").get_json()
    assert status["mode"] == "wazuh_active_response"
    assert status["worker"]["mode"] == "wazuh_active_response"

    probe_cfg = copy.deepcopy(base_cfg)
    probe_cfg["dashboard"]["database_path"] = str(tmp_path / "dash_wazuh_probe.db")
    probe_cfg["operator_auth"] = copy.deepcopy(live_cfg["operator_auth"])
    probe_cfg["remediation"] = {
        "enabled": True,
        "execution_mode": "wazuh_active_response",
        "allowed_live_agent_ids": ["001"],
        "inventory": copy.deepcopy(live_cfg["remediation"]["inventory"]),
        "endpoint_probe": {
            "enabled": True,
            "mode": "ssh_observe",
            "ssh_user": "wazuh-probe",
            "ssh_identity_path": "/etc/wazuh-ai-remediation/probe_id_ed25519",
        },
    }
    app_probe = dashboard.create_app(cfg=probe_cfg, start_runtime=False)
    assert isinstance(app_probe.config["REMEDIATION_WORKER"].adapter.endpoint_probe, SshEndpointProbe)


def _extract_sh_heredoc(script_text: str, fn_name: str) -> str:
    pattern = rf"{re.escape(fn_name)}\(\)\s*\{{.*?<<'PY'\n(.*?)\nPY"
    match = re.search(pattern, script_text, flags=re.DOTALL)
    assert match is not None, f"Missing Python heredoc in {fn_name}"
    return match.group(1)


def test_ar_script_h1_stdin_operation_and_h2_quoted_iptables_and_flock(tmp_path):
    script_text = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "sys.stdin.readline()" in script_text
    assert "sys.stdin.read()" not in script_text
    assert "fcntl.flock" in script_text
    assert "LOCK_EX" in script_text

    # H1: parse_stdin uses readline(), reads operation="add"/"delete", allows delete without ttl_seconds
    validate_py = _extract_sh_heredoc(script_text, "validate_inputs_py")
    del_payload = json.dumps({
        "command": "wazuh-active-response-block-ip-temp",
        "parameters": {
            "alert": {
                "data": {
                    "operation": "delete",
                    "srcip": "203.0.113.50",
                    "execution_id": "ex-h1-1",
                    "rule_handle": "wazuh-ai-rem:ex-h1-1:abcdef012345",
                }
            }
        },
    })
    # Append trailing non-JSON second line to prove readline() stops after first line without waiting for EOF/extra data
    val_script = tmp_path / "validate_helper.py"
    val_script.write_text(validate_py, encoding="utf-8")
    proc_del = subprocess.run(
        [sys.executable, str(val_script), "parse_stdin"],
        input=del_payload + "\nTRAILING_SECOND_LINE_IGNORED",
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_del.returncode == 0, proc_del.stderr
    parsed_del = json.loads(proc_del.stdout)
    assert parsed_del["command"] == "delete"
    assert parsed_del["ttl_seconds"] == 0

    add_payload = json.dumps({
        "command": "wazuh-active-response-block-ip-temp",
        "parameters": {
            "alert": {
                "data": {
                    "operation": "add",
                    "srcip": "203.0.113.50",
                    "execution_id": "ex-h1-1",
                    "rule_handle": "wazuh-ai-rem:ex-h1-1:abcdef012345",
                    "ttl_seconds": 300,
                }
            }
        },
    })
    proc_add = subprocess.run(
        [sys.executable, str(val_script), "parse_stdin"],
        input=add_payload + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_add.returncode == 0, proc_add.stderr
    assert json.loads(proc_add.stdout)["command"] == "add"

    # H2: iptables_owned_py handles quoted --comment "..." without substring collisions or xargs word-split bugs
    ipt_py = _extract_sh_heredoc(script_text, "iptables_owned_py")
    ipt_script = tmp_path / "ipt_owned.py"
    ipt_script.write_text(ipt_py, encoding="utf-8")

    state_file = tmp_path / "fake_ipt_calls.json"
    fake_ipt_py = tmp_path / "fake_iptables.py"
    fake_ipt_py.write_text(
        "import json, sys\n"
        f"state_path = {str(state_file)!r}\n"
        "args = sys.argv[1:]\n"
        "if args == ['-S', 'INPUT']:\n"
        "    print('-P INPUT ACCEPT')\n"
        "    print('-A INPUT -s 203.0.113.50/32 -m comment --comment \"wazuh-ai-rem:ex-h2:abc123\" -j DROP')\n"
        "    print('-A INPUT -s 203.0.113.51/32 -m comment --comment \"wazuh-ai-rem:ex-h2:abc123999\" -j DROP')\n"
        "    print('-A INPUT -s 198.51.100.88/32 -m comment --comment \"admin manual rule\" -j DROP')\n"
        "else:\n"
        "    calls = json.loads(open(state_path, encoding='utf-8').read()) if __import__('os').path.exists(state_path) else []\n"
        "    calls.append(args)\n"
        "    open(state_path, 'w', encoding='utf-8').write(json.dumps(calls))\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        shim = tmp_path / "fake_iptables.cmd"
        shim.write_text(f'@echo off\r\n"{sys.executable}" "{fake_ipt_py}" %*\r\n', encoding="utf-8")
    else:
        shim = tmp_path / "fake_iptables"
        shim.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" "{fake_ipt_py}" "$@"\n', encoding="utf-8")
        shim.chmod(0o755)

    p_present = subprocess.run(
        [sys.executable, str(ipt_script), str(shim), "present", "wazuh-ai-rem:ex-h2:abc123"],
        capture_output=True, text=True, check=False,
    )
    assert p_present.returncode == 0
    p_absent = subprocess.run(
        [sys.executable, str(ipt_script), str(shim), "present", "wazuh-ai-rem:ex-h2:abc"],
        capture_output=True, text=True, check=False,
    )
    assert p_absent.returncode == 1

    p_del = subprocess.run(
        [sys.executable, str(ipt_script), str(shim), "delete", "wazuh-ai-rem:ex-h2:abc123"],
        capture_output=True, text=True, check=False,
    )
    assert p_del.returncode == 0, p_del.stderr
    calls = json.loads(state_file.read_text(encoding="utf-8"))
    assert calls == [[
        "-D", "INPUT", "-s", "203.0.113.50/32", "-m", "comment", "--comment", "wazuh-ai-rem:ex-h2:abc123", "-j", "DROP"
    ]]


def test_wazuh_dispatch_m1_connection_error_classification_and_ssh_probe(tmp_path, monkeypatch):
    now = [datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)]
    _, auth, planner, rem_store, approval, adapter, worker, fw, srv = _setup_wazuh_worker(
        tmp_path, clock=lambda: now[0],
    )
    step = {"action_id": "block_source_ip_temporary", "parameters": {"source_ip": "203.0.113.50", "ttl_seconds": 300}}

    # M1: ConnectTimeout and ConnectionRefusedError -> not_sent
    srv.connect_timeout_on_ar = True
    assert adapter.dispatch(execution_id="ex-ct", dispatch_id="d-1", target_agent_id="001", step=step, idempotency_key="ik-1").outcome == "not_sent"
    srv.connect_timeout_on_ar = False

    srv.connection_refused_on_ar = True
    assert adapter.dispatch(execution_id="ex-cr", dispatch_id="d-2", target_agent_id="001", step=step, idempotency_key="ik-2").outcome == "not_sent"
    srv.connection_refused_on_ar = False

    # M1: Other requests.ConnectionError (e.g. RemoteDisconnected after request sent) -> uncertain + uncertain_hold -> reconcile
    srv.connection_error_after_send = True
    ex_disc = _approve(monkeypatch, now=now[0], auth=auth, planner=planner, approval=approval, request_id="req-wz-disc")
    res_disc = worker.claim_and_execute(ex_disc)
    assert res_disc["status"] == "uncertain"
    assert "dispatch_uncertain:ConnectionError" in res_disc["error_code"]
    assert rem_store.list_resource_locks()[0]["status"] == "uncertain_hold"

    srv.connection_error_after_send = False
    rec_disc = worker.reconcile_execution(ex_disc)
    assert rec_disc["status"] == "succeeded"
    assert fw.apply_count == 1
    assert worker.run_cleanup(ex_disc)["cleanup_status"] == "completed"

    # H3: SshEndpointProbe validation & execution (mocked runner)
    with pytest.raises(ValueError):
        normalize_remediation_config({
            "remediation": {"endpoint_probe": {"enabled": True, "mode": "none", "ssh_user": "u", "ssh_identity_path": "/k"}}
        })
    with pytest.raises(ValueError):
        normalize_remediation_config({
            "remediation": {"endpoint_probe": {"enabled": True, "mode": "ssh_observe", "ssh_user": "", "ssh_identity_path": "/k"}}
        })

    runner_calls = []

    def fake_runner(cmd, **kw):
        runner_calls.append({"cmd": list(cmd), "input": kw.get("input")})

        class _P:
            def __init__(self, rc, out):
                self.returncode = rc
                self.stdout = out

        if "--observe" in cmd:
            return _P(0, json.dumps({
                "state": "applied",
                "rule_handle": "wazuh-ai-rem:ex-p:abc",
                "owner_execution_id": "ex-p",
                "source_ip": "203.0.113.50",
            }))
        return _P(0, "DROP_TIMEOUT\n")

    probe = SshEndpointProbe(
        ssh_host="198.51.100.20",
        ssh_user="soc-probe",
        ssh_identity_path="/tmp/probe.key",
        traffic_probe_host="203.0.113.50",
        traffic_probe_user="kali",
        traffic_probe_identity_path="/tmp/kali.key",
        runner=fake_runner,
    )
    assert probe(action="preflight", execution_id="", resource_handle="", target_agent_id="001", source_ip="203.0.113.50")["admin_reachable"] is True
    ver = probe(action="verify", execution_id="ex-p", resource_handle="wazuh-ai-rem:ex-p:abc", target_agent_id="001", source_ip="203.0.113.50")
    assert ver == {
        "rule_present": True,
        "owner_execution_id": "ex-p",
        "blocked_traffic": True,
        "admin_reachable": True,
        "traffic_probe_reason": "traffic_dropped_timeout",
    }
    traffic_calls = [c for c in runner_calls if "python3" in c["cmd"]]
    assert len(traffic_calls) == 1
    tc = traffic_calls[0]
    py_idx = tc["cmd"].index("python3")
    assert tc["cmd"][py_idx + 1] == "-"
    assert isinstance(tc["input"], str) and "DROP_TIMEOUT" in tc["input"]
    assert all("\n" not in arg and ";" not in arg for arg in tc["cmd"])

    probe_no_traffic = SshEndpointProbe(
        ssh_host="198.51.100.20",
        ssh_user="soc-probe",
        ssh_identity_path="/tmp/probe.key",
        runner=fake_runner,
    )
    ver_nt = probe_no_traffic(action="verify", execution_id="ex-p", resource_handle="wazuh-ai-rem:ex-p:abc", target_agent_id="001", source_ip="203.0.113.50")
    assert ver_nt["blocked_traffic"] is False
    assert ver_nt["traffic_probe_reason"] == "traffic_probe_unconfigured"


def test_ar_script_preserves_stdin_line_across_heredoc_and_executes_on_posix(tmp_path):
    script_text = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "\r\n" not in SCRIPT_PATH.read_bytes().decode("utf-8")
    assert "IFS= read -r stdin_line" in script_text
    assert "WAZUH_AR_STDIN_LINE" in script_text

    if os.name != "posix" or shutil.which("bash") is None:
        return

    iptables_log = tmp_path / "iptables_rules.txt"
    iptables_stub = tmp_path / "iptables_stub.py"
    iptables_stub.write_text(
        "\n".join([
            "#!/usr/bin/env python3",
            "import pathlib, sys",
            f"log = pathlib.Path({str(iptables_log)!r})",
            "rules = log.read_text().splitlines() if log.exists() else []",
            "args = sys.argv[1:]",
            "if args == ['-S', 'INPUT']:",
            "    print('-P INPUT ACCEPT')",
            "    for r in rules:",
            "        print(r)",
            "elif args[:2] == ['-I', 'INPUT']:",
            "    rules.insert(0, '-A INPUT ' + ' '.join(args[3:]))",
            "    log.write_text('\\n'.join(rules))",
            "elif args[:2] == ['-D', 'INPUT']:",
            "    target = '-A INPUT ' + ' '.join(args[2:])",
            "    rules = [r for r in rules if r != target]",
            "    log.write_text('\\n'.join(rules))",
        ]) + "\n",
        encoding="utf-8",
    )
    iptables_stub.chmod(0o755)

    env = dict(os.environ)
    env["WAZUH_AR_STATE_DIR"] = str(tmp_path / "state")
    env["WAZUH_AR_PROTECTED_FILE"] = str(tmp_path / "protected.conf")
    env["WAZUH_AR_IPTABLES_BIN"] = str(iptables_stub)
    env["WAZUH_AR_PYTHON_BIN"] = sys.executable

    handle = "wazuh-ai-rem:ex-bash-1:deadbeef1234"
    add_msg = json.dumps({
        "version": 1,
        "command": "add",
        "parameters": {"alert": {"data": {"operation": "add", "srcip": "203.0.113.55", "execution_id": "ex-bash-1", "rule_handle": handle, "ttl_seconds": 120}}},
    }) + "\n"
    proc_add = subprocess.run(["bash", str(SCRIPT_PATH)], input=add_msg, capture_output=True, text=True, env=env, check=False)
    assert proc_add.returncode == 0, proc_add.stderr
    proc_obs = subprocess.run(["bash", str(SCRIPT_PATH), "--observe", handle], capture_output=True, text=True, env=env, check=False)
    assert proc_obs.returncode == 0, proc_obs.stderr
    assert json.loads(proc_obs.stdout)["state"] == "applied"
    del_msg = json.dumps({
        "version": 1,
        "command": "delete",
        "parameters": {"alert": {"data": {"operation": "delete", "srcip": "203.0.113.55", "execution_id": "ex-bash-1", "rule_handle": handle}}},
    }) + "\n"
    proc_del = subprocess.run(["bash", str(SCRIPT_PATH)], input=del_msg, capture_output=True, text=True, env=env, check=False)
    assert proc_del.returncode == 0, proc_del.stderr
    proc_obs2 = subprocess.run(["bash", str(SCRIPT_PATH), "--observe", handle], capture_output=True, text=True, env=env, check=False)
    assert json.loads(proc_obs2.stdout)["state"] == "absent"


def test_verify_waits_for_owner_metadata_after_rule_appears():
    """#65 L15 (RUN-05/06): the AR script inserts the iptables rule before writing the owner state file,
    and --observe reads the state file before checking iptables. A verify that lands in that window sees
    state=applied with owner_execution_id="" and used to stop retrying -> ownership_mismatch -> uncertain
    -> reconcile (verify details lost). Verify must keep observing until the owner is recorded."""
    observe_outputs = iter([
        {"state": "applied", "rule_handle": "wazuh-ai-rem:ex-r:abc", "owner_execution_id": "", "source_ip": "203.0.113.50"},
        {"state": "applied", "rule_handle": "wazuh-ai-rem:ex-r:abc", "owner_execution_id": "ex-r", "source_ip": "203.0.113.50"},
    ])
    sleeps = []

    class _P:
        def __init__(self, rc, out):
            self.returncode = rc
            self.stdout = out

    def fake_runner(cmd, **kwargs):
        if "--observe" in cmd:
            return _P(0, json.dumps(next(observe_outputs)))
        return _P(0, "DROP_TIMEOUT\n")

    probe = SshEndpointProbe(
        ssh_host="198.51.100.20",
        ssh_user="soc-probe",
        ssh_identity_path="/tmp/probe.key",
        traffic_probe_host="203.0.113.50",
        traffic_probe_user="kali",
        traffic_probe_identity_path="/tmp/kali.key",
        runner=fake_runner,
        verify_attempts=4,
        sleep=sleeps.append,
    )
    ver = probe(action="verify", execution_id="ex-r", resource_handle="wazuh-ai-rem:ex-r:abc",
                target_agent_id="001", source_ip="203.0.113.50")
    assert ver["owner_execution_id"] == "ex-r"
    assert ver["rule_present"] is True
    assert ver["blocked_traffic"] is True
    assert sleeps == [1.0]


def test_verify_still_fails_closed_when_owner_never_appears():
    class _P:
        def __init__(self, rc, out):
            self.returncode = rc
            self.stdout = out

    calls = []

    def fake_runner(cmd, **kwargs):
        calls.append(cmd)
        if "--observe" in cmd:
            return _P(0, json.dumps({"state": "applied", "rule_handle": "wazuh-ai-rem:ex-r:abc", "owner_execution_id": ""}))
        return _P(0, "DROP_TIMEOUT\n")

    probe = SshEndpointProbe(
        ssh_host="198.51.100.20", ssh_user="soc-probe", ssh_identity_path="/tmp/probe.key",
        runner=fake_runner, verify_attempts=3, sleep=lambda _s: None,
    )
    ver = probe(action="verify", execution_id="ex-r", resource_handle="wazuh-ai-rem:ex-r:abc",
                target_agent_id="001", source_ip="203.0.113.50")
    assert ver["owner_execution_id"] == ""
    assert sum(1 for c in calls if "--observe" in c) == 3


def test_wazuh_api_body_errors_report_the_wazuh_error_code_not_http_200(tmp_path):
    """#65 L17 (OPS-07): Manager answered HTTP 200 with error=1 and failed_items[0].error.code=1707
    ("agent is not active"); the cleanup reason said `wazuh_http_200`, which hides the real cause."""
    _, _, _, _, _, adapter, _, fw, _ = _setup_wazuh_worker(tmp_path)
    body_1707 = {
        "data": {"affected_items": [], "total_affected_items": 0, "total_failed_items": 1,
                 "failed_items": [{"error": {"code": 1707, "message": "Cannot send request, agent is not active"},
                                   "id": ["001"]}]},
        "error": 1,
        "message": "AR command was not sent to any agent",
    }
    adapter._authenticate = lambda: "tok"
    adapter._api_json = lambda *a, **k: (200, body_1707)
    handle = adapter.make_resource_handle("ex-1707", "001", "203.0.113.50")
    fw.apply_rule(execution_id="ex-1707", rule_handle=handle, target_agent_id="001",
                  source_ip="203.0.113.50", ttl_seconds=300)
    res = adapter.cleanup(execution_id="ex-1707", resource_handle=handle, target_agent_id="001", source_ip="203.0.113.50")
    assert res.ok is False
    assert res.reason == "wazuh_error_1707"
    assert "manual_recovery_cmd" in res.details

    adapter._api_json = lambda *a, **k: (500, {"error": 1, "message": "boom"})
    res500 = adapter.cleanup(execution_id="ex-1707", resource_handle=handle, target_agent_id="001", source_ip="203.0.113.50")
    assert res500.reason == "wazuh_http_500"
