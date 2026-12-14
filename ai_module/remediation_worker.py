"""Durable remediation execution worker with preflight, journal, reconcile & emergency stop (R4.1 / #21)."""
from __future__ import annotations

import copy
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dashboard_time import format_utc, parse_utc
from operator_auth import ROLE_PERMISSIONS, ServiceIdentity
from remediation_actions import ActionRegistry
from remediation_planner import AssetInventory, compute_plan_sha256
from remediation_store import ApprovalError, RemediationStore


_PERMANENT_QUEUE_REFUSAL_STATUS: dict[str, str] = {
    "plan_hash_mismatch": "failed",
    "approval_invalidated": "failed",
    "operator_invalidated": "failed",
    "invalid_plan_payload": "failed",
    "unsupported_multi_step": "failed",
    "action_not_allowed": "failed",
    "tool_digest_mismatch": "failed",
    "grant_inactive": "failed",
    "plan_expired": "expired",
    "grant_expired": "expired",
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_resource_key(target_agent_id: str, step: dict[str, Any]) -> str:
    """Derive a deterministic per-resource lock key to prevent concurrent overlapping effects."""
    action_id = str(step.get("action_id") or "")
    params = step.get("parameters") or {}
    if action_id == "block_source_ip_temporary" and params.get("source_ip"):
        return f"agent:{target_agent_id}:block_ip:{params['source_ip']}"
    return f"agent:{target_agent_id}:action:{action_id}"


@dataclass(frozen=True)
class PreflightResult:
    ok: bool
    agent_active: bool = True
    state_drift: bool = False
    actual_inventory_revision: str | None = None
    actual_target_ip: str | None = None
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "agent_active": self.agent_active,
            "state_drift": self.state_drift,
            "actual_inventory_revision": self.actual_inventory_revision,
            "actual_target_ip": self.actual_target_ip,
            "reason": self.reason,
            "details": copy.deepcopy(self.details),
        }


@dataclass(frozen=True)
class DispatchResult:
    # outcome in {"not_sent", "accepted", "effect_verified", "failed_definite", "uncertain"}
    outcome: str
    resource_handle: str = ""
    idempotency_key: str = ""
    error_code: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "resource_handle": self.resource_handle,
            "idempotency_key": self.idempotency_key,
            "error_code": self.error_code,
            "details": copy.deepcopy(self.details),
        }


@dataclass(frozen=True)
class ObserveResult:
    # state in {"applied", "absent", "unknown"}
    state: str
    resource_handle: str = ""
    owner_execution_id: str = ""
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "resource_handle": self.resource_handle,
            "owner_execution_id": self.owner_execution_id,
            "reason": self.reason,
            "details": copy.deepcopy(self.details),
        }


@dataclass(frozen=True)
class VerifyResult:
    verified: bool
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "reason": self.reason,
            "details": copy.deepcopy(self.details),
        }


@dataclass(frozen=True)
class CleanupResult:
    ok: bool
    removed_handle: str = ""
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "removed_handle": self.removed_handle,
            "reason": self.reason,
            "details": copy.deepcopy(self.details),
        }


class StatefulFakeAdapter:
    """In-memory stateful fake adapter simulating external endpoint state & fault injection."""

    adapter_version = "stateful-fake-adapter-v1"
    execution_mode = "fake_dry_run"
    simulated = True

    def __init__(self, *, initial_agents: dict[str, dict[str, Any]] | None = None):
        self.agent_states: dict[str, dict[str, Any]] = copy.deepcopy(initial_agents or {
            "001": {
                "active": True,
                "inventory_revision": "rev-1",
                "ip_address": "198.51.100.20",
            }
        })
        # External applied rules keyed by resource_handle
        self.applied_rules: dict[str, dict[str, Any]] = {}
        self.preflight_calls: list[dict[str, Any]] = []
        self.dispatch_calls: list[dict[str, Any]] = []
        self.observe_calls: list[dict[str, Any]] = []
        self.verify_calls: list[dict[str, Any]] = []
        self.cleanup_calls: list[dict[str, Any]] = []

        # Deterministic fault-injection controls
        self.fail_before_dispatch: bool = False
        self.timeout_after_apply: bool = False
        self.crash_after_apply_before_return: bool = False
        self.fail_definite: bool = False
        self.verify_inconclusive: bool = False
        self.probe_unavailable: bool = False
        self.cleanup_fail: bool = False
        self.external_drift_reason: str = ""

    def preflight(
        self,
        *,
        target_agent_id: str,
        expected_inventory_revision: str,
        expected_target_ip: str,
        step: dict[str, Any],
    ) -> PreflightResult:
        self.preflight_calls.append({
            "target_agent_id": target_agent_id,
            "expected_inventory_revision": expected_inventory_revision,
            "expected_target_ip": expected_target_ip,
            "action_id": step.get("action_id"),
        })
        if self.external_drift_reason:
            return PreflightResult(
                ok=False,
                state_drift=True,
                reason=self.external_drift_reason,
            )
        agent = self.agent_states.get(target_agent_id)
        if not agent:
            return PreflightResult(
                ok=False,
                agent_active=False,
                state_drift=True,
                reason="agent_missing_from_endpoint",
            )
        actual_rev = str(agent.get("inventory_revision") or "")
        actual_ip = str(agent.get("ip_address") or "")
        active = bool(agent.get("active", True))
        drift = (not active) or (actual_rev != expected_inventory_revision) or (actual_ip != expected_target_ip)
        return PreflightResult(
            ok=not drift,
            agent_active=active,
            state_drift=drift,
            actual_inventory_revision=actual_rev,
            actual_target_ip=actual_ip,
            reason="" if not drift else "target_state_drift",
        )

    def dispatch(
        self,
        *,
        execution_id: str,
        dispatch_id: str,
        target_agent_id: str,
        step: dict[str, Any],
        idempotency_key: str,
    ) -> DispatchResult:
        params = step.get("parameters") or {}
        source_ip = str(params.get("source_ip") or "")
        ttl_seconds = int(params.get("ttl_seconds") or 300)
        handle = f"fake-ar:{execution_id}:{target_agent_id}:{source_ip}"
        self.dispatch_calls.append({
            "execution_id": execution_id,
            "dispatch_id": dispatch_id,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
            "ttl_seconds": ttl_seconds,
            "idempotency_key": idempotency_key,
            "resource_handle": handle,
        })

        if self.fail_before_dispatch:
            return DispatchResult(
                outcome="not_sent",
                idempotency_key=idempotency_key,
                error_code="transport_connect_failed",
            )
        if self.fail_definite:
            return DispatchResult(
                outcome="failed_definite",
                idempotency_key=idempotency_key,
                error_code="adapter_rejected_request",
            )

        # Idempotent apply in external state keyed by handle
        self.applied_rules[handle] = {
            "resource_handle": handle,
            "owner_execution_id": execution_id,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
            "ttl_seconds": ttl_seconds,
            "idempotency_key": idempotency_key,
        }

        if self.timeout_after_apply:
            raise TimeoutError("Lost adapter response after external apply")
        if self.crash_after_apply_before_return:
            raise RuntimeError("Simulated crash right after external apply")

        return DispatchResult(
            outcome="accepted",
            resource_handle=handle,
            idempotency_key=idempotency_key,
            details={
                "execution_mode": "fake_dry_run",
                "simulated": True,
                "adapter_version": self.adapter_version,
                "source_ip": source_ip,
                "ttl_seconds": ttl_seconds,
            },
        )

    def verify(
        self,
        *,
        execution_id: str,
        resource_handle: str,
        target_agent_id: str,
        step: dict[str, Any],
    ) -> VerifyResult:
        self.verify_calls.append({
            "execution_id": execution_id,
            "resource_handle": resource_handle,
            "target_agent_id": target_agent_id,
        })
        if self.verify_inconclusive:
            return VerifyResult(verified=False, reason="verify_probe_timeout")
        rule = self.applied_rules.get(resource_handle)
        if rule and rule.get("owner_execution_id") == execution_id:
            return VerifyResult(verified=True, details={"present": True})
        return VerifyResult(verified=False, reason="rule_not_observed")

    def observe(
        self,
        *,
        execution_id: str,
        target_agent_id: str,
        step: dict[str, Any],
        idempotency_key: str,
    ) -> ObserveResult:
        params = step.get("parameters") or {}
        source_ip = str(params.get("source_ip") or "")
        expected_handle = f"fake-ar:{execution_id}:{target_agent_id}:{source_ip}"
        self.observe_calls.append({
            "execution_id": execution_id,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
            "idempotency_key": idempotency_key,
        })
        if self.probe_unavailable:
            return ObserveResult(state="unknown", reason="probe_unavailable")
        rule = self.applied_rules.get(expected_handle)
        if rule is not None:
            return ObserveResult(
                state="applied",
                resource_handle=expected_handle,
                owner_execution_id=str(rule.get("owner_execution_id") or ""),
                details=copy.deepcopy(rule),
            )
        return ObserveResult(state="absent", resource_handle=expected_handle)

    def cleanup(
        self,
        *,
        execution_id: str,
        resource_handle: str,
        target_agent_id: str,
        source_ip: str,
    ) -> CleanupResult:
        self.cleanup_calls.append({
            "execution_id": execution_id,
            "resource_handle": resource_handle,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
        })
        if self.cleanup_fail:
            return CleanupResult(ok=False, removed_handle="", reason="endpoint_cleanup_error")
        rule = self.applied_rules.get(resource_handle)
        if rule is None:
            return CleanupResult(ok=True, removed_handle=resource_handle, reason="already_absent")
        if rule.get("owner_execution_id") != execution_id:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="ownership_mismatch_preserved_existing_rule",
            )
        del self.applied_rules[resource_handle]
        return CleanupResult(
            ok=True,
            removed_handle=resource_handle,
            details={"execution_mode": "fake_dry_run", "simulated": True, "effect": "simulated_ip_unblock"},
        )


class RemediationWorker:
    """Execution worker enforcing claim/lease, per-resource locking, preflight, durable journal & reconcile."""

    def __init__(
        self,
        rem_store: RemediationStore,
        registry: ActionRegistry,
        worker_identity: ServiceIdentity,
        adapter: Any,
        *,
        inventory: AssetInventory | None = None,
        remediation_enabled: bool | Callable[[], bool] = False,
        clock: Callable[[], datetime] | None = None,
        max_evidence_age_seconds: int = 60,
        evidence_probe: Callable[[dict[str, Any], datetime], dict[str, Any]] | None = None,
        before_dispatch_hook: Callable[[str], None] | None = None,
        after_dispatch_before_journal_hook: Callable[[str, Any], None] | None = None,
    ):
        self.rem_store = rem_store
        self.registry = registry
        self.worker_identity = worker_identity
        self.adapter = adapter
        self.inventory = inventory
        self._remediation_enabled = remediation_enabled
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.max_evidence_age_seconds = int(max_evidence_age_seconds)
        self.evidence_probe = evidence_probe
        self.before_dispatch_hook = before_dispatch_hook
        self.after_dispatch_before_journal_hook = after_dispatch_before_journal_hook
        self._cleanup_locks_guard = threading.Lock()
        self._cleanup_locks: dict[str, threading.Lock] = {}

    def _adapter_execution_mode(self) -> str:
        return str(getattr(self.adapter, "execution_mode", "fake_dry_run") or "fake_dry_run")

    def _adapter_simulated(self) -> bool:
        return bool(getattr(self.adapter, "simulated", True))

    def _get_cleanup_lock(self, execution_id: str) -> threading.Lock:
        with self._cleanup_locks_guard:
            lock = self._cleanup_locks.get(execution_id)
            if lock is None:
                lock = threading.Lock()
                self._cleanup_locks[execution_id] = lock
            return lock

    def _is_enabled(self) -> bool:
        if callable(self._remediation_enabled):
            return bool(self._remediation_enabled())
        return bool(self._remediation_enabled)

    def _now(self, now: datetime | None = None) -> datetime:
        return parse_utc(now if now is not None else self._clock(), "now")

    def _pause_for_reapproval(
        self,
        *,
        execution_id: str,
        plan_id: str,
        request_id: str,
        resource_key: str,
        fencing_token: int,
        step_rows: list[dict[str, Any]],
        reason_code: str,
        preflight_details: dict[str, Any],
        now_dt: datetime,
    ) -> dict[str, Any]:
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            updated = conn.execute(
                """UPDATE remediation_executions
                   SET status='paused_for_reapproval', error_code=?, cleanup_required=0,
                       cleanup_status='not_needed', updated_at=?, finished_at=?
                   WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                (reason_code[:64], now_iso, now_iso, execution_id, self.worker_identity.service_id, fencing_token),
            ).rowcount
            if updated != 1:
                self.rem_store.append_event(
                    conn,
                    "execution_stale_worker_ignored",
                    request_id=request_id,
                    plan_id=plan_id,
                    execution_id=execution_id,
                    actor_id=self.worker_identity.service_id,
                    outcome="blocked",
                    reason="stale_fencing_token_or_status",
                    details={"fencing_token": fencing_token, "attempted_status": "paused_for_reapproval"},
                    now_iso=now_iso,
                )
                return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]
            if step_rows:
                first = step_rows[0]
                conn.execute(
                    """INSERT OR IGNORE INTO remediation_dispatch_journal(
                           dispatch_id, execution_id, plan_id, step_index, idempotency_key,
                           resource_key, lease_owner, fencing_token, phase, preflight_json,
                           adapter_result_json, reconcile_json, error_code, created_at, updated_at, finished_at
                       ) VALUES(?,?,?,?,?,?,?,?,'paused_for_reapproval',?,'{}','{}',?,?,?,?)""",
                    (
                        f"dsp-{uuid.uuid4().hex[:16]}",
                        execution_id,
                        plan_id,
                        int(first["step_index"]),
                        first["idempotency_key"],
                        resource_key,
                        self.worker_identity.service_id,
                        fencing_token,
                        _canonical_json(preflight_details),
                        reason_code[:64],
                        now_iso,
                        now_iso,
                        now_iso,
                    ),
                )
            conn.execute(
                "DELETE FROM remediation_resource_locks WHERE resource_key=? AND execution_id=? AND fencing_token=? AND status='locked'",
                (resource_key, execution_id, fencing_token),
            )
            self.rem_store.append_event(
                conn,
                "execution_paused_for_reapproval",
                request_id=request_id,
                plan_id=plan_id,
                execution_id=execution_id,
                actor_id=self.worker_identity.service_id,
                outcome="blocked",
                reason=reason_code[:120],
                details=preflight_details,
                now_iso=now_iso,
            )
        return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

    def _run_preflight_checks(
        self,
        *,
        plan_dict: dict[str, Any],
        step_rows: list[dict[str, Any]],
        scope_override_check: dict[str, Any] | None,
        now_dt: datetime,
    ) -> tuple[bool, str, dict[str, Any]]:
        canon = json.loads(plan_dict["canonical_payload_json"])
        target = canon["target"]

        if scope_override_check:
            changed = {}
            if scope_override_check.get("target_agent_id") not in (None, target["agent_id"]):
                changed["target_agent_id"] = scope_override_check.get("target_agent_id")
            if scope_override_check.get("action_id") not in (None, step_rows[0]["action_id"]):
                changed["action_id"] = scope_override_check.get("action_id")
            if scope_override_check.get("parameters") not in (None, json.loads(step_rows[0]["parameters_json"])):
                changed["parameters"] = scope_override_check.get("parameters")
            if changed:
                return False, "scope_or_method_changed", {"changed": changed}

        if self.inventory is not None:
            try:
                asset = self.inventory.resolve(
                    target["agent_id"],
                    expected_revision=target["inventory_revision"],
                )
            except Exception as exc:
                return False, "inventory_state_drift", {"error": str(exc)}
            if asset.ip_address != target["ip_address"]:
                return False, "target_ip_drift", {
                    "expected_ip": target["ip_address"],
                    "actual_ip": asset.ip_address,
                }

        if not (canon.get("evidence_refs") or []) or not canon.get("evidence_snapshot_sha256"):
            return False, "evidence_missing", {}

        if self.evidence_probe is not None:
            probe = self.evidence_probe(canon, now_dt)
            if not isinstance(probe, dict) or probe.get("fresh") is not True or probe.get("contradicts_plan") is True:
                code = "evidence_contradicted" if (isinstance(probe, dict) and probe.get("contradicts_plan")) else "evidence_stale"
                return False, code, {"probe": probe}
        else:
            created_dt = parse_utc(canon["created_at_utc"], "created_at_utc")
            age_s = (now_dt - created_dt).total_seconds()
            if age_s > self.max_evidence_age_seconds:
                return False, "evidence_stale", {"age_seconds": int(age_s), "max_age_seconds": self.max_evidence_age_seconds}

        step_preflights = []
        for raw_step in step_rows:
            step = {
                "step_index": raw_step["step_index"],
                "action_id": raw_step["action_id"],
                "parameters": json.loads(raw_step["parameters_json"]),
            }
            try:
                pf: PreflightResult = self.adapter.preflight(
                    target_agent_id=target["agent_id"],
                    expected_inventory_revision=target["inventory_revision"],
                    expected_target_ip=target["ip_address"],
                    step=step,
                )
            except Exception as exc:
                return False, "preflight_error", {
                    "error": f"{type(exc).__name__}: {exc}"[:160],
                    "preflights": step_preflights,
                }
            step_preflights.append(pf.to_dict())
            if (
                not pf.ok
                or pf.state_drift
                or not pf.agent_active
                or (pf.actual_inventory_revision is not None and pf.actual_inventory_revision != target["inventory_revision"])
                or (pf.actual_target_ip is not None and pf.actual_target_ip != target["ip_address"])
            ):
                return False, pf.reason or "target_state_drift", {"preflights": step_preflights}

        return True, "ok", {"preflights": step_preflights}

    def claim_and_execute(
        self,
        execution_id: str,
        *,
        lease_seconds: int = 60,
        scope_override_check: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Claim an approved execution with per-resource lock, run preflight, journal, and dispatch."""
        self.worker_identity.assert_capability("execute_approved_plan")
        if not self._is_enabled():
            raise ApprovalError(
                "remediation_disabled",
                "remediation.enabled đang tắt (mặc định); từ chối dispatch",
                403,
            )

        now_dt = self._now(now)
        catalog = self.registry.unified_catalog()

        # Phase 1: Atomic Claim + Per-Resource Lock + Full Approval Verification
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self.rem_store.assert_runtime_writable(conn)

            row = conn.execute(
                "SELECT * FROM remediation_executions WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
            if row is None:
                raise ApprovalError("execution_not_found", "Không tìm thấy execution", 404)
            if row["status"] != "queued":
                raise ApprovalError("already_claimed", f"Execution đang ở trạng thái {row['status']}", 409)
            if parse_utc(row["deadline_at"], "deadline_at") <= now_dt:
                conn.execute(
                    "UPDATE remediation_executions SET status='expired', error_code='deadline_expired', updated_at=?, finished_at=? "
                    "WHERE execution_id=? AND status='queued'",
                    (now_iso, now_iso, execution_id),
                )
                conn.commit()
                raise ApprovalError("execution_expired", "Execution deadline đã hết hạn", 409)

            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (row["plan_id"],)).fetchone()
            if plan is None or plan["status"] != "approved":
                raise ApprovalError("approval_invalidated", "Kế hoạch không còn trạng thái approved hợp lệ", 409)
            if parse_utc(plan["expires_at"], "plan.expires_at") <= now_dt:
                raise ApprovalError("plan_expired", "Kế hoạch đã hết hạn", 409)

            canon = json.loads(plan["canonical_payload_json"])
            computed_sha = compute_plan_sha256(canon)
            if computed_sha != plan["plan_sha256"] or computed_sha != row["plan_sha256"]:
                raise ApprovalError("plan_hash_mismatch", "Hash kế hoạch không khớp khi preflight", 409)

            approval = conn.execute(
                "SELECT * FROM plan_approvals WHERE approval_id=?",
                (row["approval_id"],),
            ).fetchone()
            if approval is None or approval["plan_sha256"] != computed_sha:
                raise ApprovalError("approval_invalidated", "Bản ghi plan_approvals không khớp", 409)

            op = conn.execute(
                "SELECT role, role_version, disabled FROM operator_identities WHERE operator_id=?",
                (approval["operator_id"],),
            ).fetchone()
            if op is None or op["disabled"] or int(op["role_version"]) != int(approval["role_version"]):
                raise ApprovalError("operator_invalidated", "Operator duyệt đã bị vô hiệu hóa hoặc đổi quyền", 403)
            perms = ROLE_PERMISSIONS.get(op["role"], frozenset())
            if "confirm" not in perms or "execute" not in perms:
                raise ApprovalError("operator_invalidated", "Role operator không còn quyền confirm/execute", 403)

            steps = conn.execute(
                "SELECT * FROM remediation_plan_steps WHERE plan_id=? ORDER BY step_index",
                (row["plan_id"],),
            ).fetchall()
            if not steps:
                raise ApprovalError("invalid_plan_payload", "Plan không có bước thực thi nào", 422)
            step_rows = [dict(s) for s in steps]
            if len(step_rows) > 1:
                raise ApprovalError(
                    "unsupported_multi_step",
                    "RemediationWorker hiện chỉ hỗ trợ kế hoạch 1 bước nguyên tử; chặn kế hoạch nhiều bước để tránh bỏ sót bước",
                    422,
                )

            # Verify action catalog digests haven't drifted
            for s in step_rows:
                meta = catalog.get(s["action_id"])
                if meta is None or meta["kind"] != "write":
                    raise ApprovalError("action_not_allowed", f"Action {s['action_id']} không hợp lệ trong catalog", 403)
                for key in ("schema_sha256", "handler_sha256", "policy_sha256", "script_sha256"):
                    if meta.get(key) != s.get(key):
                        raise ApprovalError("tool_digest_mismatch", f"Digest {key} của action đã thay đổi", 409)

            grant = conn.execute(
                "SELECT * FROM tool_grants WHERE request_id=? AND plan_sha256=? AND kind='write' AND status='active' "
                "ORDER BY created_at DESC LIMIT 1",
                (row["request_id"], computed_sha),
            ).fetchone()
            if grant is None:
                raise ApprovalError("grant_inactive", "Write grant của kế hoạch không còn hiệu lực", 403)
            if parse_utc(grant["expires_at"], "grant.expires_at") <= now_dt:
                raise ApprovalError("grant_expired", "Write grant đã hết hạn", 403)

            first_step_parsed = {
                "action_id": step_rows[0]["action_id"],
                "parameters": json.loads(step_rows[0]["parameters_json"]),
            }
            resource_key = compute_resource_key(row["target_agent_id"], first_step_parsed)

            # Check per-resource lock (never blindly steal expired lease!)
            existing_lock = conn.execute(
                "SELECT * FROM remediation_resource_locks WHERE resource_key=?",
                (resource_key,),
            ).fetchone()
            if existing_lock is not None:
                if existing_lock["status"] == "uncertain_hold":
                    raise ApprovalError(
                        "resource_uncertain_hold",
                        "Tài nguyên đang bị giữ ở trạng thái uncertain_hold; cần reconcile trước",
                        409,
                    )
                if parse_utc(existing_lock["lease_expires_at"], "lease_expires_at") > now_dt:
                    raise ApprovalError(
                        "resource_locked",
                        f"Tài nguyên {resource_key} đang được giữ bởi {existing_lock['lease_owner']}",
                        409,
                    )
                # Stale lease expired -> hold as uncertain & require explicit reconcile!
                conn.execute(
                    "UPDATE remediation_resource_locks SET status='uncertain_hold', updated_at=? WHERE resource_key=?",
                    (now_iso, resource_key),
                )
                conn.execute(
                    "UPDATE remediation_executions SET status='uncertain', error_code='stale_lease_uncertain', updated_at=? "
                    "WHERE execution_id=? AND status='running'",
                    (now_iso, existing_lock["execution_id"]),
                )
                conn.commit()
                raise ApprovalError(
                    "stale_lease_requires_reconcile",
                    "Lease cũ đã hết hạn nhưng chưa biết kết quả thực thi; chuyển sang uncertain_hold để reconcile",
                    409,
                )

            max_fence = conn.execute(
                "SELECT COALESCE(MAX(fencing_token), 0) FROM remediation_executions"
            ).fetchone()[0]
            fencing_token = int(max_fence) + 1
            lease_exp = format_utc(now_dt + timedelta(seconds=lease_seconds))

            conn.execute(
                """INSERT INTO remediation_resource_locks(
                       resource_key, execution_id, plan_id, lease_owner, fencing_token,
                       status, lease_expires_at, acquired_at, updated_at
                   ) VALUES(?,?,?,?,?,'locked',?,?,?)""",
                (
                    resource_key,
                    execution_id,
                    row["plan_id"],
                    self.worker_identity.service_id,
                    fencing_token,
                    lease_exp,
                    now_iso,
                    now_iso,
                ),
            )
            claimed = conn.execute(
                """UPDATE remediation_executions
                   SET status='running', execution_mode=?, lease_owner=?, lease_expires_at=?,
                       fencing_token=?, resource_key=?, attempt_count=attempt_count+1, updated_at=?
                   WHERE execution_id=? AND status='queued'""",
                (
                    self._adapter_execution_mode(),
                    self.worker_identity.service_id,
                    lease_exp,
                    fencing_token,
                    resource_key,
                    now_iso,
                    execution_id,
                ),
            ).rowcount
            if claimed != 1:
                raise ApprovalError("already_claimed", "Worker khác đã claim execution này (CAS)", 409)

            plan_dict = dict(plan)
            exec_dict = dict(row)
            grant_id = grant["grant_id"]

        # Phase 2: Preflight checks outside DB lock
        try:
            pf_ok, pf_code, pf_details = self._run_preflight_checks(
                plan_dict=plan_dict,
                step_rows=step_rows,
                scope_override_check=scope_override_check,
                now_dt=self._now(now),
            )
        except Exception as exc:
            pf_ok = False
            pf_code = "preflight_error"
            pf_details = {"error": f"{type(exc).__name__}: {exc}"[:160]}
        if not pf_ok:
            return self._pause_for_reapproval(
                execution_id=execution_id,
                plan_id=exec_dict["plan_id"],
                request_id=exec_dict["request_id"],
                resource_key=resource_key,
                fencing_token=fencing_token,
                step_rows=step_rows,
                reason_code=pf_code,
                preflight_details=pf_details,
                now_dt=self._now(now),
            )

        # Phase 3: Re-verify gate & record durable dispatch intent BEFORE adapter call
        dispatch_id = f"dsp-{uuid.uuid4().hex[:16]}"
        first_step = step_rows[0]
        first_step_obj = {
            "step_index": first_step["step_index"],
            "action_id": first_step["action_id"],
            "parameters": json.loads(first_step["parameters_json"]),
        }

        aborted_before_dispatch = False
        with self.rem_store.tx_with_busy_retry() as conn:
            gate_dt = self._now(now)
            gate_iso = self.rem_store.check_and_advance_clock(conn, gate_dt)

            rt = conn.execute(
                "SELECT kill_switch_active, recovery_required FROM remediation_runtime_state WHERE singleton=1"
            ).fetchone()
            cur_plan = conn.execute("SELECT status FROM remediation_plans WHERE plan_id=?", (exec_dict["plan_id"],)).fetchone()
            cur_exec = conn.execute("SELECT * FROM remediation_executions WHERE execution_id=?", (execution_id,)).fetchone()

            abort_code = None
            abort_status = "cancelled"
            if rt and (rt["kill_switch_active"] or rt["recovery_required"]):
                abort_code = "kill_switch_active" if rt["kill_switch_active"] else "recovery_required"
            elif cur_plan is None or cur_plan["status"] != "approved":
                abort_code = "approval_revoked"
            elif (
                cur_exec["status"] != "running"
                or cur_exec["lease_owner"] != self.worker_identity.service_id
                or int(cur_exec["fencing_token"]) != fencing_token
            ):
                abort_code = "lease_lost"
            elif parse_utc(cur_exec["deadline_at"], "deadline_at") <= gate_dt:
                abort_code = "deadline_expired"
                abort_status = "expired"
            elif cur_exec["lease_expires_at"] and parse_utc(cur_exec["lease_expires_at"], "lease_expires_at") <= gate_dt:
                abort_code = "lease_expired"

            if abort_code == "lease_lost":
                self.rem_store.append_event(
                    conn,
                    "execution_stale_worker_ignored",
                    request_id=exec_dict["request_id"],
                    plan_id=exec_dict["plan_id"],
                    execution_id=execution_id,
                    actor_id=self.worker_identity.service_id,
                    outcome="blocked",
                    reason="lease_lost_before_dispatch",
                    details={"fencing_token": fencing_token},
                    now_iso=gate_iso,
                )
                aborted_before_dispatch = True
            elif abort_code is not None:
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status=?, error_code=?, cleanup_required=0, cleanup_status='not_needed',
                           updated_at=?, finished_at=?
                       WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                    (abort_status, abort_code, gate_iso, gate_iso, execution_id, self.worker_identity.service_id, fencing_token),
                ).rowcount
                if upd == 1:
                    conn.execute(
                        "DELETE FROM remediation_resource_locks WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                        (resource_key, execution_id, fencing_token),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_aborted_before_dispatch",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason=abort_code,
                        now_iso=gate_iso,
                    )
                else:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="stale_fencing_token_or_status",
                        details={"fencing_token": fencing_token, "attempted_abort": abort_code},
                        now_iso=gate_iso,
                    )
                aborted_before_dispatch = True
            else:
                # Consume single write grant atomically when recording dispatch intent
                g_upd = conn.execute(
                    """UPDATE tool_grants
                       SET uses_consumed = uses_consumed + 1,
                           status = CASE WHEN uses_consumed + 1 >= max_uses THEN 'exhausted' ELSE 'active' END
                       WHERE grant_id=? AND status='active' AND uses_consumed < max_uses""",
                    (grant_id,),
                ).rowcount
                if g_upd != 1:
                    upd = conn.execute(
                        """UPDATE remediation_executions
                           SET status='cancelled', error_code='grant_exhausted', cleanup_required=0,
                               cleanup_status='not_needed', updated_at=?, finished_at=?
                           WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                        (gate_iso, gate_iso, execution_id, self.worker_identity.service_id, fencing_token),
                    ).rowcount
                    if upd == 1:
                        conn.execute(
                            "DELETE FROM remediation_resource_locks WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                            (resource_key, execution_id, fencing_token),
                        )
                        self.rem_store.append_event(
                            conn,
                            "execution_aborted_before_dispatch",
                            request_id=exec_dict["request_id"],
                            plan_id=exec_dict["plan_id"],
                            execution_id=execution_id,
                            actor_id=self.worker_identity.service_id,
                            outcome="blocked",
                            reason="grant_exhausted",
                            now_iso=gate_iso,
                        )
                    else:
                        self.rem_store.append_event(
                            conn,
                            "execution_stale_worker_ignored",
                            request_id=exec_dict["request_id"],
                            plan_id=exec_dict["plan_id"],
                            execution_id=execution_id,
                            actor_id=self.worker_identity.service_id,
                            outcome="blocked",
                            reason="stale_fencing_token_or_status",
                            details={"fencing_token": fencing_token, "attempted_abort": "grant_exhausted"},
                            now_iso=gate_iso,
                        )
                    aborted_before_dispatch = True
                else:
                    conn.execute(
                        "INSERT INTO tool_grant_usage(grant_id, invocation_id, tool_id, created_at) VALUES(?,?,?,?)",
                        (grant_id, dispatch_id, first_step["action_id"], gate_iso),
                    )
                    conn.execute(
                        """INSERT INTO remediation_dispatch_journal(
                               dispatch_id, execution_id, plan_id, step_index, idempotency_key,
                               resource_key, lease_owner, fencing_token, phase, preflight_json,
                               adapter_result_json, reconcile_json, error_code, created_at, updated_at, finished_at
                           ) VALUES(?,?,?,?,?,?,?,?,'intent_recorded',?,'{}','{}','',?,?,NULL)""",
                        (
                            dispatch_id,
                            execution_id,
                            exec_dict["plan_id"],
                            int(first_step["step_index"]),
                            first_step["idempotency_key"],
                            resource_key,
                            self.worker_identity.service_id,
                            fencing_token,
                            _canonical_json(pf_details),
                            gate_iso,
                            gate_iso,
                        ),
                    )

        if aborted_before_dispatch:
            return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

        if self.before_dispatch_hook is not None:
            self.before_dispatch_hook(dispatch_id)

        # Phase 4: External dispatch & verification outside DB lock
        dispatch_error: str | None = None
        dispatch_res: DispatchResult | None = None
        verify_res: VerifyResult | None = None
        try:
            dispatch_res = self.adapter.dispatch(
                execution_id=execution_id,
                dispatch_id=dispatch_id,
                target_agent_id=exec_dict["target_agent_id"],
                step=first_step_obj,
                idempotency_key=first_step["idempotency_key"],
            )
        except Exception as exc:
            dispatch_error = f"{type(exc).__name__}: {exc}"[:120]

        if dispatch_error is None and self.after_dispatch_before_journal_hook is not None:
            self.after_dispatch_before_journal_hook(dispatch_id, dispatch_res)

        if dispatch_error is None and dispatch_res is not None and dispatch_res.outcome == "accepted":
            try:
                verify_res = self.adapter.verify(
                    execution_id=execution_id,
                    resource_handle=dispatch_res.resource_handle,
                    target_agent_id=exec_dict["target_agent_id"],
                    step=first_step_obj,
                )
            except Exception as exc:
                verify_res = VerifyResult(verified=False, reason=f"{type(exc).__name__}: {exc}"[:120])

        finished_dt = self._now(now)
        exec_mode = self._adapter_execution_mode()
        is_simulated = self._adapter_simulated()
        with self.rem_store.tx_with_busy_retry() as conn:
            finished_iso = self.rem_store.check_and_advance_clock(conn, finished_dt)

            if dispatch_error is not None or dispatch_res is None or dispatch_res.outcome == "uncertain":
                err_code = dispatch_error or (dispatch_res.error_code if dispatch_res else "dispatch_uncertain") or "dispatch_uncertain"
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='uncertain', error_code=?, cleanup_owner=?, updated_at=?
                       WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                    (err_code[:64], self.worker_identity.service_id, finished_iso, execution_id, self.worker_identity.service_id, fencing_token),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="stale_fencing_token_or_status",
                        details={"dispatch_id": dispatch_id, "fencing_token": fencing_token, "attempted_status": "uncertain"},
                        now_iso=finished_iso,
                    )
                else:
                    conn.execute(
                        """UPDATE remediation_dispatch_journal
                           SET phase='uncertain', adapter_result_json=?, error_code=?, updated_at=?
                           WHERE dispatch_id=? AND fencing_token=?""",
                        (_canonical_json(dispatch_res.to_dict() if dispatch_res else {"error": err_code}), err_code[:64], finished_iso, dispatch_id, fencing_token),
                    )
                    conn.execute(
                        "UPDATE remediation_resource_locks SET status='uncertain_hold', updated_at=? WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                        (finished_iso, resource_key, execution_id, fencing_token),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_dispatch_uncertain",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="uncertain",
                        reason=err_code[:120],
                        details={"dispatch_id": dispatch_id},
                        now_iso=finished_iso,
                    )
            elif dispatch_res.outcome in {"not_sent", "failed_definite"}:
                err_code = dispatch_res.error_code or dispatch_res.outcome
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='failed', error_code=?, result_json=?, cleanup_required=0,
                           cleanup_status='not_needed', updated_at=?, finished_at=?
                       WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                    (
                        err_code[:64],
                        _canonical_json({"dispatch": dispatch_res.to_dict()}),
                        finished_iso,
                        finished_iso,
                        execution_id,
                        self.worker_identity.service_id,
                        fencing_token,
                    ),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="stale_fencing_token_or_status",
                        details={"dispatch_id": dispatch_id, "fencing_token": fencing_token, "attempted_status": "failed"},
                        now_iso=finished_iso,
                    )
                else:
                    conn.execute(
                        """UPDATE remediation_dispatch_journal
                           SET phase='failed', adapter_result_json=?, error_code=?, updated_at=?, finished_at=?
                           WHERE dispatch_id=? AND fencing_token=?""",
                        (_canonical_json(dispatch_res.to_dict()), err_code[:64], finished_iso, finished_iso, dispatch_id, fencing_token),
                    )
                    conn.execute(
                        "DELETE FROM remediation_resource_locks WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                        (resource_key, execution_id, fencing_token),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_dispatch_failed",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="failed",
                        reason=err_code[:120],
                        now_iso=finished_iso,
                    )
            elif dispatch_res.outcome == "accepted" and (verify_res is None or not verify_res.verified):
                # Outcome accepted -> verify must succeed, else uncertain!
                err_code = (verify_res.reason if verify_res else "") or "verify_inconclusive"
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='uncertain', error_code=?, cleanup_owner=?, updated_at=?
                       WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                    (err_code[:64], self.worker_identity.service_id, finished_iso, execution_id, self.worker_identity.service_id, fencing_token),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="stale_fencing_token_or_status",
                        details={"dispatch_id": dispatch_id, "fencing_token": fencing_token, "attempted_status": "uncertain"},
                        now_iso=finished_iso,
                    )
                else:
                    conn.execute(
                        """UPDATE remediation_dispatch_journal
                           SET phase='uncertain', adapter_result_json=?, error_code=?, updated_at=?
                           WHERE dispatch_id=? AND fencing_token=?""",
                        (
                            _canonical_json({"dispatch": dispatch_res.to_dict(), "verify": verify_res.to_dict() if verify_res else None}),
                            err_code[:64],
                            finished_iso,
                            dispatch_id,
                            fencing_token,
                        ),
                    )
                    conn.execute(
                        "UPDATE remediation_resource_locks SET status='uncertain_hold', updated_at=? WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                        (finished_iso, resource_key, execution_id, fencing_token),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_verify_inconclusive",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="uncertain",
                        reason=err_code[:120],
                        now_iso=finished_iso,
                    )
            else:
                ttl_seconds = int(first_step_obj["parameters"].get("ttl_seconds") or 300)
                cleanup_deadline_iso = format_utc(finished_dt + timedelta(seconds=ttl_seconds))
                step_result = {
                    "step_index": first_step["step_index"],
                    "action_id": first_step["action_id"],
                    "resource_handle": dispatch_res.resource_handle,
                    "source_ip": first_step_obj["parameters"].get("source_ip"),
                    "ttl_seconds": ttl_seconds,
                    "idempotency_key": first_step["idempotency_key"],
                    "dispatch": dispatch_res.to_dict(),
                    "verify": verify_res.to_dict() if verify_res else None,
                }
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='succeeded', execution_mode=?, result_json=?, cleanup_owner=?, cleanup_required=1,
                           cleanup_status='pending', cleanup_deadline_at=COALESCE(cleanup_deadline_at, ?),
                           updated_at=?, finished_at=?
                       WHERE execution_id=? AND status='running' AND lease_owner=? AND fencing_token=?""",
                    (
                        exec_mode,
                        _canonical_json({
                            "steps": [step_result],
                            "execution_mode": exec_mode,
                            "simulated": is_simulated,
                            "effect_verified": True,
                        }),
                        self.worker_identity.service_id,
                        cleanup_deadline_iso,
                        finished_iso,
                        finished_iso,
                        execution_id,
                        self.worker_identity.service_id,
                        fencing_token,
                    ),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="stale_fencing_token_or_status",
                        details={"dispatch_id": dispatch_id, "fencing_token": fencing_token, "attempted_status": "succeeded"},
                        now_iso=finished_iso,
                    )
                else:
                    conn.execute(
                        """UPDATE remediation_dispatch_journal
                           SET phase='verified', adapter_result_json=?, updated_at=?, finished_at=?
                           WHERE dispatch_id=? AND fencing_token=?""",
                        (_canonical_json(step_result), finished_iso, finished_iso, dispatch_id, fencing_token),
                    )
                    conn.execute(
                        "DELETE FROM remediation_resource_locks WHERE resource_key=? AND execution_id=? AND fencing_token=?",
                        (resource_key, execution_id, fencing_token),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_verified",
                        request_id=exec_dict["request_id"],
                        plan_id=exec_dict["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="allowed",
                        reason="effect_verified",
                        details={"dispatch_id": dispatch_id, "cleanup_deadline_at": cleanup_deadline_iso},
                        now_iso=finished_iso,
                    )

        return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

    def reconcile_execution(
        self,
        execution_id: str,
        *,
        force_running_reconcile: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Observe external state for an uncertain/interrupted execution without blind retry."""
        self.worker_identity.assert_capability("reconcile_cleanup")
        now_dt = self._now(now)

        row = self.rem_store.get_execution(execution_id)
        if row is None:
            raise ApprovalError("execution_not_found", "Không tìm thấy execution", 404)
        if row["status"] == "running":
            lease_exp = row.get("lease_expires_at")
            is_expired = bool(lease_exp and parse_utc(lease_exp, "lease_expires_at") <= now_dt)
            if not is_expired and not force_running_reconcile:
                raise ApprovalError("lease_still_active", "Execution đang chạy với lease còn hạn", 409)
        elif row["status"] != "uncertain":
            return row

        plan = self.rem_store.get_plan(row["plan_id"])
        if plan is None or not plan.get("steps"):
            raise ApprovalError("plan_not_found", "Không tìm thấy plan của execution", 404)
        first_step = plan["steps"][0]

        try:
            obs: ObserveResult = self.adapter.observe(
                execution_id=execution_id,
                target_agent_id=row["target_agent_id"],
                step=first_step,
                idempotency_key=first_step["idempotency_key"],
            )
        except Exception as exc:
            obs = ObserveResult(
                state="unknown",
                reason=f"observe_error:{type(exc).__name__}"[:120],
                details={"error": str(exc)[:200]},
            )

        rec_dt = self._now(now)
        exec_mode = self._adapter_execution_mode()
        is_simulated = self._adapter_simulated()
        with self.rem_store.tx_with_busy_retry() as conn:
            rec_iso = self.rem_store.check_and_advance_clock(conn, rec_dt)
            journal_rows = conn.execute(
                "SELECT dispatch_id FROM remediation_dispatch_journal WHERE execution_id=? ORDER BY created_at DESC LIMIT 1",
                (execution_id,),
            ).fetchall()
            latest_dispatch_id = journal_rows[0]["dispatch_id"] if journal_rows else None

            if obs.state == "applied":
                ttl_seconds = int((first_step.get("parameters") or {}).get("ttl_seconds") or 300)
                fallback_cleanup_deadline = format_utc(rec_dt + timedelta(seconds=ttl_seconds))
                step_result = {
                    "step_index": first_step["step_index"],
                    "action_id": first_step["action_id"],
                    "resource_handle": obs.resource_handle,
                    "source_ip": (first_step.get("parameters") or {}).get("source_ip"),
                    "ttl_seconds": ttl_seconds,
                    "idempotency_key": first_step["idempotency_key"],
                    "reconciled": True,
                }
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='succeeded', execution_mode=?, error_code='', result_json=?,
                           cleanup_owner=?, cleanup_required=1, cleanup_status='pending',
                           cleanup_deadline_at=COALESCE(cleanup_deadline_at, ?),
                           updated_at=?, finished_at=COALESCE(finished_at, ?)
                       WHERE execution_id=? AND status IN ('uncertain','running')""",
                    (
                        exec_mode,
                        _canonical_json({
                            "steps": [step_result],
                            "execution_mode": exec_mode,
                            "simulated": is_simulated,
                            "reconciled_applied": True,
                        }),
                        row.get("cleanup_owner") or self.worker_identity.service_id,
                        fallback_cleanup_deadline,
                        rec_iso,
                        rec_iso,
                        execution_id,
                    ),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="reconcile_cas_conflict",
                        now_iso=rec_iso,
                    )
                else:
                    if latest_dispatch_id:
                        conn.execute(
                            """UPDATE remediation_dispatch_journal
                               SET phase='reconciled_applied', reconcile_json=?, error_code='',
                                   updated_at=?, finished_at=?
                               WHERE dispatch_id=?""",
                            (_canonical_json(obs.to_dict()), rec_iso, rec_iso, latest_dispatch_id),
                        )
                    conn.execute("DELETE FROM remediation_resource_locks WHERE execution_id=?", (execution_id,))
                    self.rem_store.append_event(
                        conn,
                        "execution_reconciled_applied",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="allowed",
                        reason="reconciled_applied",
                        details=obs.to_dict(),
                        now_iso=rec_iso,
                    )
            elif obs.state == "absent":
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET status='failed', error_code='reconciled_absent',
                           cleanup_required=0, cleanup_status='not_needed',
                           updated_at=?, finished_at=?
                       WHERE execution_id=? AND status IN ('uncertain','running')""",
                    (rec_iso, rec_iso, execution_id),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="reconcile_cas_conflict",
                        now_iso=rec_iso,
                    )
                else:
                    if latest_dispatch_id:
                        conn.execute(
                            """UPDATE remediation_dispatch_journal
                               SET phase='reconciled_absent', reconcile_json=?, error_code='reconciled_absent',
                                   updated_at=?, finished_at=?
                               WHERE dispatch_id=?""",
                            (_canonical_json(obs.to_dict()), rec_iso, rec_iso, latest_dispatch_id),
                        )
                    conn.execute("DELETE FROM remediation_resource_locks WHERE execution_id=?", (execution_id,))
                    self.rem_store.append_event(
                        conn,
                        "execution_reconciled_absent",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="enforced",
                        reason="reconciled_absent_no_blind_retry",
                        details=obs.to_dict(),
                        now_iso=rec_iso,
                    )
            else:
                upd = conn.execute(
                    "UPDATE remediation_executions SET status='uncertain', error_code='reconcile_inconclusive', updated_at=? WHERE execution_id=? AND status IN ('uncertain','running')",
                    (rec_iso, execution_id),
                ).rowcount
                if upd != 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_stale_worker_ignored",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="blocked",
                        reason="reconcile_cas_conflict",
                        now_iso=rec_iso,
                    )
                else:
                    if latest_dispatch_id:
                        conn.execute(
                            """UPDATE remediation_dispatch_journal
                               SET phase='uncertain', reconcile_json=?, error_code='reconcile_inconclusive', updated_at=?
                               WHERE dispatch_id=?""",
                            (_canonical_json(obs.to_dict()), rec_iso, latest_dispatch_id),
                        )
                    conn.execute(
                        "UPDATE remediation_resource_locks SET status='uncertain_hold', updated_at=? WHERE execution_id=?",
                        (rec_iso, execution_id),
                    )
                    self.rem_store.append_event(
                        conn,
                        "execution_reconcile_inconclusive",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="uncertain",
                        reason=obs.reason or "state_unknown",
                        details=obs.to_dict(),
                        now_iso=rec_iso,
                    )

        return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

    def reconcile_stale_leases(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Scan uncertain and expired-lease running executions and reconcile each via observe."""
        self.worker_identity.assert_capability("reconcile_cleanup")
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        with self.rem_store.tx_with_busy_retry() as conn:
            rows = conn.execute(
                "SELECT execution_id FROM remediation_executions "
                "WHERE status='uncertain' OR (status='running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)",
                (now_iso,),
            ).fetchall()
        return [self.reconcile_execution(r["execution_id"], force_running_reconcile=True, now=now_dt) for r in rows]

    def _terminalize_permanent_refusal(
        self,
        *,
        execution_id: str,
        terminal_status: str,
        error_code: str,
        reason_message: str,
        now_dt: datetime,
    ) -> dict[str, Any]:
        """Move a permanently refused queued execution to a terminal state so it is not re-polled."""
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            row = conn.execute(
                "SELECT request_id, plan_id FROM remediation_executions WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
            upd = conn.execute(
                """UPDATE remediation_executions
                   SET status=?, error_code=?, cleanup_required=0, cleanup_status='not_needed',
                       updated_at=?, finished_at=?
                   WHERE execution_id=? AND status='queued'""",
                (terminal_status, error_code[:64], now_iso, now_iso, execution_id),
            ).rowcount
            if upd == 1 and row is not None:
                self.rem_store.append_event(
                    conn,
                    "execution_permanently_refused",
                    request_id=row["request_id"],
                    plan_id=row["plan_id"],
                    execution_id=execution_id,
                    actor_id=self.worker_identity.service_id,
                    outcome="blocked",
                    reason=error_code[:120],
                    details={
                        "terminal_status": terminal_status,
                        "error_code": error_code,
                        "message": str(reason_message or "")[:200],
                    },
                    now_iso=now_iso,
                )
        return self.rem_store.get_execution(execution_id) or {
            "execution_id": execution_id,
            "status": terminal_status,
            "error_code": error_code,
        }

    def run_queued_executions(self, *, limit: int = 10, now: datetime | None = None) -> list[dict[str, Any]]:
        """Dispatch approved executions still in 'queued', oldest first.

        Each one goes through claim_and_execute, so approval, hash, operator,
        kill-switch, preflight and deadline checks all still apply; a refusal
        for one execution is recorded and never blocks the rest. Permanent,
        non-recoverable Phase 1 refusals are terminalized ('failed'/'expired')
        with an immutable ledger event so they do not starve the LIMIT queue.
        """
        self.worker_identity.assert_capability("execute_approved_plan")
        if not self._is_enabled():
            return []
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            rows = conn.execute(
                "SELECT execution_id FROM remediation_executions WHERE status='queued' "
                "ORDER BY created_at, execution_id LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            execution_id = row["execution_id"]
            try:
                results.append(self.claim_and_execute(execution_id, now=now_dt))
            except ApprovalError as exc:
                terminal_status = _PERMANENT_QUEUE_REFUSAL_STATUS.get(exc.code)
                if terminal_status is not None:
                    results.append(
                        self._terminalize_permanent_refusal(
                            execution_id=execution_id,
                            terminal_status=terminal_status,
                            error_code=exc.code,
                            reason_message=str(exc),
                            now_dt=now_dt,
                        )
                    )
                else:
                    results.append({"execution_id": execution_id, "status": "refused", "error_code": exc.code})
            except Exception as exc:  # adapter/runtime fault: leave it to reconcile, keep draining the queue
                results.append({
                    "execution_id": execution_id,
                    "status": "error",
                    "error_code": f"dispatch_exception:{type(exc).__name__}",
                })
        return results

    def run_cleanup(self, execution_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        """Durable cleanup permitted even under kill switch, plan revoke, or expired operator session."""
        self.worker_identity.assert_capability("reconcile_cleanup")
        now_dt = self._now(now)

        with self._get_cleanup_lock(execution_id):
            row = self.rem_store.get_execution(execution_id)
            if row is None:
                raise ApprovalError("execution_not_found", "Không tìm thấy execution", 404)
            if row["status"] == "uncertain":
                row = self.reconcile_execution(execution_id, now=now_dt)
                if row["status"] == "uncertain":
                    raise ApprovalError(
                        "reconcile_required_before_cleanup",
                        "Execution vẫn ở trạng thái uncertain; cần reconcile rõ ràng trước cleanup",
                        409,
                    )
            if row["cleanup_status"] == "completed" or not row["cleanup_required"]:
                return row
            if row["cleanup_status"] != "pending":
                return row
            if row["cleanup_owner"] and row["cleanup_owner"] != self.worker_identity.service_id:
                raise ApprovalError("cleanup_owner_mismatch", "Worker không sở hữu cleanup resource này", 403)

            steps = (row.get("result") or {}).get("steps") or []
            valid_steps = [
                step_res for step_res in steps
                if isinstance(step_res, dict)
                and str(step_res.get("resource_handle") or "").strip()
                and str(step_res.get("source_ip") or "").strip()
            ]
            if not steps or len(valid_steps) != len(steps):
                done_dt = self._now(now)
                with self.rem_store.tx_with_busy_retry() as conn:
                    done_iso = self.rem_store.check_and_advance_clock(conn, done_dt)
                    upd = conn.execute(
                        """UPDATE remediation_executions
                           SET cleanup_status='failed', cleanup_result_json=?, updated_at=?
                           WHERE execution_id=? AND cleanup_status='pending'""",
                        (
                            _canonical_json({"error": "missing_cleanup_handle", "rollbacks": []}),
                            done_iso,
                            execution_id,
                        ),
                    ).rowcount
                    if upd == 1:
                        self.rem_store.append_event(
                            conn,
                            "execution_cleanup_failed",
                            request_id=row["request_id"],
                            plan_id=row["plan_id"],
                            execution_id=execution_id,
                            actor_id=self.worker_identity.service_id,
                            outcome="failed",
                            reason="missing_cleanup_handle",
                            details={"rollbacks": 0},
                            now_iso=done_iso,
                        )
                return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

            rollback_results = []
            all_ok = True
            for step_res in valid_steps:
                handle = str(step_res["resource_handle"]).strip()
                source_ip = str(step_res["source_ip"]).strip()
                try:
                    cb: CleanupResult = self.adapter.cleanup(
                        execution_id=execution_id,
                        resource_handle=handle,
                        target_agent_id=row["target_agent_id"],
                        source_ip=source_ip,
                    )
                except Exception as exc:
                    cb = CleanupResult(
                        ok=False,
                        removed_handle="",
                        reason=f"cleanup_error:{type(exc).__name__}"[:120],
                        details={"error": str(exc)[:200]},
                    )
                rollback_results.append(cb.to_dict())
                if not cb.ok:
                    all_ok = False

            done_dt = self._now(now)
            with self.rem_store.tx_with_busy_retry() as conn:
                done_iso = self.rem_store.check_and_advance_clock(conn, done_dt)
                cleanup_status = "completed" if all_ok else "failed"
                upd = conn.execute(
                    """UPDATE remediation_executions
                       SET cleanup_status=?, cleanup_result_json=?, updated_at=?
                       WHERE execution_id=? AND cleanup_status='pending'""",
                    (cleanup_status, _canonical_json({"rollbacks": rollback_results}), done_iso, execution_id),
                ).rowcount
                if upd == 1:
                    self.rem_store.append_event(
                        conn,
                        "execution_cleanup_completed" if all_ok else "execution_cleanup_failed",
                        request_id=row["request_id"],
                        plan_id=row["plan_id"],
                        execution_id=execution_id,
                        actor_id=self.worker_identity.service_id,
                        outcome="allowed" if all_ok else "failed",
                        reason="cleanup_preserved_post_stop" if all_ok else "cleanup_adapter_failed",
                        details={"rollbacks": len(rollback_results)},
                        now_iso=done_iso,
                    )

            return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

    def run_due_cleanups(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Execute all pending cleanups whose cleanup_deadline_at <= now (survives kill switch/restart)."""
        self.worker_identity.assert_capability("reconcile_cleanup")
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        with self.rem_store.tx_with_busy_retry() as conn:
            rows = conn.execute(
                "SELECT execution_id FROM remediation_executions "
                "WHERE status='succeeded' AND cleanup_required=1 AND cleanup_status='pending' "
                "AND cleanup_deadline_at IS NOT NULL AND cleanup_deadline_at <= ?",
                (now_iso,),
            ).fetchall()
        return [self.run_cleanup(r["execution_id"], now=now_dt) for r in rows]
