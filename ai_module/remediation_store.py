"""Transactional SQLite persistence for R2.3 approvals, tool grants, and fake execution journals (#18)."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dashboard_time import format_utc, parse_utc


_CLOCK_BACKWARD_TOLERANCE = timedelta(seconds=5)


class ApprovalError(ValueError):
    """Typed approval/grant/execution state-machine failure carrying HTTP status."""

    def __init__(self, code: str, message: str, http_status: int = 409):
        self.code = str(code)
        self.http_status = int(http_status)
        super().__init__(str(message))


class RemediationStore:
    """Single-DB transactional persistence wrapping DashboardStore (SQLite v11)."""

    def __init__(self, dashboard_store: Any, *, busy_retries: int = 8, retry_delay_s: float = 0.015):
        self.store = dashboard_store
        self.busy_retries = busy_retries
        self.retry_delay_s = retry_delay_s

    @contextmanager
    def tx_with_busy_retry(self):
        attempt = 0
        while True:
            try:
                with self.store.transaction() as connection:
                    yield connection
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < self.busy_retries:
                    attempt += 1
                    time.sleep(self.retry_delay_s * attempt)
                    continue
                raise

    @staticmethod
    def check_and_advance_clock(connection: sqlite3.Connection, now_dt: datetime) -> str:
        """Fail closed if wall clock regresses > 5s relative to monotonic ledger timestamp."""
        now_iso = format_utc(now_dt)
        row = connection.execute(
            "SELECT max_observed_utc FROM remediation_runtime_state WHERE singleton=1"
        ).fetchone()
        if row and row["max_observed_utc"]:
            max_dt = parse_utc(row["max_observed_utc"], "max_observed_utc")
            if max_dt - now_dt > _CLOCK_BACKWARD_TOLERANCE:
                raise ApprovalError(
                    "clock_anomaly",
                    "Đồng hồ hệ thống lùi bất thường; tạm khóa duyệt và thực thi để bảo vệ hạn dùng",
                    409,
                )
            if now_dt > max_dt:
                connection.execute(
                    "UPDATE remediation_runtime_state SET max_observed_utc=?, updated_at=? WHERE singleton=1",
                    (now_iso, now_iso),
                )
        else:
            connection.execute(
                "UPDATE remediation_runtime_state SET max_observed_utc=?, updated_at=? WHERE singleton=1",
                (now_iso, now_iso),
            )
        return now_iso

    @staticmethod
    def assert_runtime_writable(connection: sqlite3.Connection) -> None:
        state = connection.execute(
            "SELECT recovery_required, recovery_reason, kill_switch_active, kill_switch_reason "
            "FROM remediation_runtime_state WHERE singleton=1"
        ).fetchone()
        if state is None:
            return
        if state["recovery_required"]:
            raise ApprovalError(
                "recovery_required",
                f"Hệ thống đang ở chế độ recovery ({state['recovery_reason'] or 'db_restored'}); cần reconcile trước khi cấp/duyệt",
                409,
            )
        if state["kill_switch_active"]:
            raise ApprovalError(
                "kill_switch_active",
                f"Kill switch đang bật ({state['kill_switch_reason'] or 'manual'}); chặn mọi phê duyệt và thực thi mới",
                409,
            )

    @staticmethod
    def append_event(
        connection: sqlite3.Connection,
        event_type: str,
        *,
        request_id: str = "",
        plan_id: str = "",
        execution_id: str = "",
        actor_id: str = "",
        outcome: str,
        reason: str = "",
        details: dict[str, Any] | None = None,
        now_iso: str,
    ) -> None:
        connection.execute(
            """INSERT INTO remediation_events(
                   event_type, request_id, plan_id, execution_id, actor_id,
                   outcome, reason, details_json, created_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                event_type[:64],
                request_id[:64],
                plan_id[:64],
                execution_id[:64],
                actor_id[:64],
                outcome[:32],
                str(reason or "")[:200],
                json.dumps(details or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                now_iso,
            ),
        )

    def get_runtime_state(self) -> dict[str, Any]:
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT max_observed_utc, recovery_required, recovery_reason, "
                "kill_switch_active, kill_switch_reason, updated_at "
                "FROM remediation_runtime_state WHERE singleton=1"
            ).fetchone()
        if row is None:
            return {
                "max_observed_utc": "",
                "recovery_required": False,
                "recovery_reason": "",
                "kill_switch_active": False,
                "kill_switch_reason": "",
                "updated_at": "",
            }
        data = dict(row)
        data["recovery_required"] = bool(data["recovery_required"])
        data["kill_switch_active"] = bool(data["kill_switch_active"])
        return data

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM remediation_plans WHERE plan_id=?",
                (plan_id,),
            ).fetchone()
            if row is None:
                return None
            plan = dict(row)
            plan["requires_step_up"] = bool(plan["requires_step_up"])
            plan["canonical_payload"] = json.loads(plan.pop("canonical_payload_json"))
            plan["presentation"] = json.loads(plan.pop("presentation_json"))
            steps = [
                dict(step)
                for step in connection.execute(
                    "SELECT step_index, idempotency_key, action_id, action_version, parameters_json, "
                    "script_name, script_sha256, handler_sha256, schema_sha256, policy_sha256 "
                    "FROM remediation_plan_steps WHERE plan_id=? ORDER BY step_index",
                    (plan_id,),
                ).fetchall()
            ]
            for step in steps:
                step["parameters"] = json.loads(step.pop("parameters_json"))
            plan["steps"] = steps
            approval = connection.execute(
                "SELECT approval_id, plan_id, plan_sha256, operator_id, operator_role, "
                "role_version, channel, channel_event_id, approved_at, execution_deadline_at "
                "FROM plan_approvals WHERE plan_id=?",
                (plan_id,),
            ).fetchone()
            plan["approval"] = dict(approval) if approval else None
            execution = connection.execute(
                "SELECT execution_id, approval_id, plan_id, plan_sha256, request_id, target_agent_id, "
                "status, execution_mode, deadline_at, attempt_count, result_json, error_code, "
                "cleanup_required, cleanup_status, cleanup_owner, cleanup_result_json, "
                "created_at, updated_at, finished_at "
                "FROM remediation_executions WHERE plan_id=?",
                (plan_id,),
            ).fetchone()
            if execution:
                ex = dict(execution)
                ex["cleanup_required"] = bool(ex["cleanup_required"])
                ex["result"] = json.loads(ex.pop("result_json"))
                ex["cleanup_result"] = json.loads(ex.pop("cleanup_result_json"))
                plan["execution"] = ex
            else:
                plan["execution"] = None
            return plan

    def get_previous_plan(self, request_id: str, plan_version: int) -> dict[str, Any] | None:
        """Read-only lookup for the immediately preceding plan version in the same request."""
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT plan_id FROM remediation_plans WHERE request_id=? AND plan_version < ? "
                "ORDER BY plan_version DESC LIMIT 1",
                (request_id, int(plan_version)),
            ).fetchone()
        if row is None:
            return None
        return self.get_plan(row["plan_id"])

    def get_active_challenge_meta(self, plan_id: str) -> dict[str, Any] | None:
        """Read-only metadata of active challenge; intentionally excludes challenge_sha256."""
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT challenge_id, plan_id, plan_sha256, operator_id, session_id, "
                "role_version, status, created_at, expires_at "
                "FROM approval_challenges WHERE plan_id=? AND status='active' "
                "ORDER BY created_at DESC LIMIT 1",
                (plan_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_plans(self, *, request_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        checked_limit = max(1, min(int(limit), 200))
        with closing(self.store._connect()) as connection:
            if request_id:
                rows = connection.execute(
                    "SELECT plan_id, request_id, plan_version, plan_sha256, target_agent_id, target_ip, "
                    "inventory_revision, risk_level, requires_step_up, status, submitted_by, "
                    "reviewed_by, reviewed_at, expires_at, created_at, updated_at "
                    "FROM remediation_plans WHERE request_id=? ORDER BY created_at DESC LIMIT ?",
                    (request_id, checked_limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT plan_id, request_id, plan_version, plan_sha256, target_agent_id, target_ip, "
                    "inventory_revision, risk_level, requires_step_up, status, submitted_by, "
                    "reviewed_by, reviewed_at, expires_at, created_at, updated_at "
                    "FROM remediation_plans ORDER BY created_at DESC LIMIT ?",
                    (checked_limit,),
                ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["requires_step_up"] = bool(item["requires_step_up"])
            result.append(item)
        return result

    def get_execution(self, execution_id: str) -> dict[str, Any] | None:
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM remediation_executions WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["cleanup_required"] = bool(data["cleanup_required"])
        data["result"] = json.loads(data.pop("result_json"))
        data["cleanup_result"] = json.loads(data.pop("cleanup_result_json"))
        return data

    def list_executions(self, *, plan_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        checked_limit = max(1, min(int(limit), 200))
        with closing(self.store._connect()) as connection:
            if plan_id:
                rows = connection.execute(
                    "SELECT * FROM remediation_executions WHERE plan_id=? ORDER BY created_at DESC LIMIT ?",
                    (plan_id, checked_limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM remediation_executions ORDER BY created_at DESC LIMIT ?",
                    (checked_limit,),
                ).fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["cleanup_required"] = bool(data["cleanup_required"])
            data["result"] = json.loads(data.pop("result_json"))
            data["cleanup_result"] = json.loads(data.pop("cleanup_result_json"))
            out.append(data)
        return out

    def get_tool_grant(self, grant_id: str) -> dict[str, Any] | None:
        with closing(self.store._connect()) as connection:
            row = connection.execute("SELECT * FROM tool_grants WHERE grant_id=?", (grant_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["scope"] = json.loads(data.pop("scope_json"))
        return data

    def list_tool_grants(self, *, request_id: str | None = None) -> list[dict[str, Any]]:
        with closing(self.store._connect()) as connection:
            if request_id:
                rows = connection.execute(
                    "SELECT * FROM tool_grants WHERE request_id=? ORDER BY created_at DESC",
                    (request_id,),
                ).fetchall()
            else:
                rows = connection.execute("SELECT * FROM tool_grants ORDER BY created_at DESC").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["scope"] = json.loads(data.pop("scope_json"))
            out.append(data)
        return out

    def get_tool_access_request(self, access_request_id: str) -> dict[str, Any] | None:
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM tool_access_requests WHERE access_request_id=?",
                (access_request_id,),
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["scope"] = json.loads(data.pop("scope_json"))
        data["evidence_refs"] = json.loads(data.pop("evidence_refs_json"))
        return data

    def list_tool_access_requests(self, *, request_id: str | None = None) -> list[dict[str, Any]]:
        with closing(self.store._connect()) as connection:
            if request_id:
                rows = connection.execute(
                    "SELECT * FROM tool_access_requests WHERE request_id=? ORDER BY created_at DESC",
                    (request_id,),
                ).fetchall()
            else:
                rows = connection.execute("SELECT * FROM tool_access_requests ORDER BY created_at DESC").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["scope"] = json.loads(data.pop("scope_json"))
            data["evidence_refs"] = json.loads(data.pop("evidence_refs_json"))
            out.append(data)
        return out

    def list_events(self, *, request_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        checked_limit = max(1, min(int(limit), 500))
        with closing(self.store._connect()) as connection:
            if request_id:
                rows = connection.execute(
                    "SELECT * FROM remediation_events WHERE request_id=? ORDER BY id DESC LIMIT ?",
                    (request_id, checked_limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM remediation_events ORDER BY id DESC LIMIT ?",
                    (checked_limit,),
                ).fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["details"] = json.loads(data.pop("details_json"))
            out.append(data)
        return out

    def list_outbox_events(self, *, request_id: str | None = None) -> list[dict[str, Any]]:
        with closing(self.store._connect()) as connection:
            if request_id:
                rows = connection.execute(
                    "SELECT * FROM remediation_outbox WHERE request_id=? ORDER BY created_at ASC",
                    (request_id,),
                ).fetchall()
            else:
                rows = connection.execute("SELECT * FROM remediation_outbox ORDER BY created_at ASC").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["payload"] = json.loads(data.pop("payload_json"))
            out.append(data)
        return out

    def list_dispatch_journal(
        self,
        *,
        execution_id: str | None = None,
        phase: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        checked_limit = max(1, min(int(limit), 500))
        clauses = []
        params: list[Any] = []
        if execution_id:
            clauses.append("execution_id=?")
            params.append(execution_id)
        if phase:
            clauses.append("phase=?")
            params.append(phase)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(checked_limit)
        with closing(self.store._connect()) as connection:
            rows = connection.execute(
                f"SELECT * FROM remediation_dispatch_journal {where_sql} ORDER BY created_at ASC, step_index ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["preflight"] = json.loads(item.pop("preflight_json"))
            item["adapter_result"] = json.loads(item.pop("adapter_result_json"))
            item["reconcile"] = json.loads(item.pop("reconcile_json"))
            out.append(item)
        return out

    def list_resource_locks(self) -> list[dict[str, Any]]:
        with closing(self.store._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM remediation_resource_locks ORDER BY acquired_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]
