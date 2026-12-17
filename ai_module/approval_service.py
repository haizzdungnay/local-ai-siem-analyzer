"""Two-step human approval, dynamic tool grants, kill-switch recovery & fake executor (R2.3 / #18)."""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dashboard_time import format_utc, parse_utc
from operator_auth import (
    ROLE_PERMISSIONS,
    McpCallerBinding,
    OperatorAuthError,
    OperatorAuthService,
    OperatorSessionContext,
    ServiceIdentity,
)
from remediation_actions import ActionRegistry
from remediation_planner import RemediationPlanner, compare_plans_for_reapproval, compute_plan_sha256
from remediation_store import ApprovalError, RemediationStore


CHALLENGE_TTL_SECONDS = 600
MIN_EXECUTION_DEADLINE_SECONDS = 60
MAX_EXECUTION_DEADLINE_SECONDS = 900
DEFAULT_GRANT_TTL_SECONDS = 300
MAX_GRANT_TTL_SECONDS = 600


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class ApprovalService:
    """Backend state machine enforcing two-step review -> confirm, grants, and fail-closed safety."""

    def __init__(
        self,
        rem_store: RemediationStore,
        auth_service: OperatorAuthService,
        planner: RemediationPlanner | None = None,
        registry: ActionRegistry | None = None,
        *,
        execution_mode: str = "fake_dry_run",
        clock: Callable[[], datetime] | None = None,
        max_evidence_age_seconds: int = 60,
    ):
        self.rem_store = rem_store
        self.auth_service = auth_service
        self.planner = planner
        self.registry = registry or (planner.registry if planner is not None else ActionRegistry())
        self.execution_mode = str(execution_mode or "fake_dry_run")
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        # Display-only mirror of RemediationWorker's threshold; the worker enforces it.
        self.max_evidence_age_seconds = int(max_evidence_age_seconds)

    def _now(self, now: datetime | None = None) -> datetime:
        return parse_utc(now if now is not None else self._clock(), "now")

    @staticmethod
    def _assert_fresh_operator_in_tx(
        connection: Any,
        session_ctx: OperatorSessionContext,
        permission: str,
        *,
        risk_level: str = "low",
        auth_service: OperatorAuthService,
        now_dt: datetime,
    ) -> dict[str, Any]:
        if not isinstance(session_ctx, OperatorSessionContext):
            raise OperatorAuthError("unauthenticated", "Thiếu OperatorSessionContext hợp lệ", 401)
        auth_service.require_permission(session_ctx, permission, risk_level=risk_level, now=now_dt)

        op = connection.execute(
            "SELECT operator_id, role, role_version, disabled FROM operator_identities WHERE operator_id=?",
            (session_ctx.operator_id,),
        ).fetchone()
        if op is None:
            raise OperatorAuthError("unauthenticated", "Operator không tồn tại", 401)
        if op["disabled"]:
            raise OperatorAuthError("account_disabled", "Tài khoản operator đã bị vô hiệu hóa", 403)
        if int(op["role_version"]) != int(session_ctx.role_version):
            raise OperatorAuthError("role_changed", "Quyền operator đã thay đổi giữa quy trình; cần xác thực lại", 401)
        if permission not in ROLE_PERMISSIONS.get(op["role"], frozenset()):
            raise OperatorAuthError("forbidden_role", f"Role {op['role']} không có quyền {permission}", 403)

        sess = connection.execute(
            "SELECT revoked_at, expires_at, reauth_at FROM operator_sessions WHERE session_id=?",
            (session_ctx.session_id,),
        ).fetchone()
        if sess is None or sess["revoked_at"] is not None:
            raise OperatorAuthError("session_revoked", "Session operator đã bị thu hồi", 401)
        if parse_utc(sess["expires_at"], "expires_at") <= now_dt:
            raise OperatorAuthError("session_expired", "Session operator đã hết hạn", 401)
        if risk_level == "medium":
            db_reauth = sess["reauth_at"]
            if not db_reauth:
                raise OperatorAuthError(
                    "step_up_required",
                    "Thao tác cần xác thực lại mật khẩu (step-up reauth)",
                    403,
                )
            reauth_dt = parse_utc(db_reauth, "reauth_at")
            if now_dt - reauth_dt > timedelta(seconds=auth_service.config["reauth_window_seconds"]):
                raise OperatorAuthError(
                    "step_up_required",
                    "Phiên step-up đã hết hạn; vui lòng xác thực lại mật khẩu",
                    403,
                )
        return dict(op)

    def submit_plan(
        self,
        plan_bundle: dict[str, Any],
        session_ctx: OperatorSessionContext,
        *,
        request_scope: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(plan_bundle, dict) or not isinstance(plan_bundle.get("canonical_payload"), dict):
            raise ApprovalError("invalid_plan_payload", "plan_bundle thiếu canonical_payload", 422)
        canon = plan_bundle["canonical_payload"]
        expected_sha = compute_plan_sha256(canon)
        if plan_bundle.get("plan_sha256") != expected_sha:
            raise ApprovalError("plan_hash_mismatch", "plan_sha256 không khớp canonical_payload", 422)

        now_dt = self._now(now)
        plan_id = str(plan_bundle["plan_id"])
        request_id = str(canon["request_id"])
        plan_version = int(canon["plan_version"])
        expires_at = str(canon["expires_at_utc"])
        if parse_utc(expires_at, "expires_at_utc") <= now_dt:
            raise ApprovalError("plan_expired", "Plan đã hết hạn ngay khi nộp", 409)

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "investigate", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            req = conn.execute(
                "SELECT request_id, status FROM remediation_requests WHERE request_id=?",
                (request_id,),
            ).fetchone()
            if req is None:
                conn.execute(
                    """INSERT INTO remediation_requests(
                           request_id, agent_id, created_by, status, scope_json, deadline_at, created_at, updated_at
                       ) VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        request_id,
                        canon["target"]["agent_id"],
                        session_ctx.operator_id,
                        "open",
                        _canonical_json(request_scope or {"agent_id": canon["target"]["agent_id"]}),
                        expires_at,
                        now_iso,
                        now_iso,
                    ),
                )
            elif req["status"] in {"closed", "cancelled", "expired"}:
                raise ApprovalError("request_closed", f"Request {request_id} không còn mở ({req['status']})", 409)

            # #48: a reused (request_id, plan_version) must be rejected before
            # anything is superseded, as a typed 409 instead of the UNIQUE
            # IntegrityError (HTTP 500) the INSERT below would raise.
            existing = conn.execute(
                "SELECT plan_id, status FROM remediation_plans "
                "WHERE plan_id=? OR (request_id=? AND plan_version=?) LIMIT 1",
                (plan_id, request_id, plan_version),
            ).fetchone()
            if existing is not None:
                latest = conn.execute(
                    "SELECT MAX(plan_version) AS max_version FROM remediation_plans WHERE request_id=?",
                    (request_id,),
                ).fetchone()
                next_version = int(latest["max_version"] or 0) + 1
                raise ApprovalError(
                    "plan_version_conflict",
                    f"Request {request_id} đã có plan_version {plan_version} "
                    f"({existing['plan_id']}, {existing['status']}); hãy nộp plan_version {next_version}",
                    409,
                )

            # Supersede earlier unapproved plans for the same request and revoke their active challenges.
            prior_open = conn.execute(
                "SELECT plan_id FROM remediation_plans WHERE request_id=? AND status IN ('awaiting_review','awaiting_confirmation')",
                (request_id,),
            ).fetchall()
            for old in prior_open:
                conn.execute(
                    "UPDATE remediation_plans SET status='superseded', updated_at=? WHERE plan_id=?",
                    (now_iso, old["plan_id"]),
                )
                conn.execute(
                    """UPDATE approval_challenges
                       SET status='revoked', invalidated_at=?, invalidation_reason='plan_superseded'
                       WHERE plan_id=? AND status='active'""",
                    (now_iso, old["plan_id"]),
                )

            conn.execute(
                """INSERT INTO remediation_plans(
                       plan_id, request_id, plan_version, plan_sha256, target_agent_id, target_ip,
                       inventory_revision, risk_level, requires_step_up, canonical_payload_json,
                       presentation_json, status, submitted_by, reviewed_by, reviewed_role_version,
                       reviewed_at, expires_at, max_execution_seconds, created_at, updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'awaiting_review',?,NULL,NULL,NULL,?,?,?,?)""",
                (
                    plan_id,
                    request_id,
                    plan_version,
                    expected_sha,
                    canon["target"]["agent_id"],
                    canon["target"]["ip_address"],
                    canon["target"]["inventory_revision"],
                    canon["risk_level"],
                    int(bool(canon["requires_step_up"])),
                    _canonical_json(canon),
                    _canonical_json(plan_bundle.get("presentation") or {}),
                    session_ctx.operator_id,
                    expires_at,
                    int(canon.get("max_execution_seconds", MAX_EXECUTION_DEADLINE_SECONDS)),
                    now_iso,
                    now_iso,
                ),
            )
            for step in canon["steps"]:
                conn.execute(
                    """INSERT INTO remediation_plan_steps(
                           plan_id, step_index, idempotency_key, action_id, action_version,
                           parameters_json, script_name, script_sha256, handler_sha256,
                           schema_sha256, policy_sha256
                       ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        plan_id,
                        int(step["step_index"]),
                        step["idempotency_key"],
                        step["action_id"],
                        step["action_version"],
                        _canonical_json(step["parameters"]),
                        step["script_name"],
                        step["script_sha256"],
                        step["handler_sha256"],
                        step["schema_sha256"],
                        step["policy_sha256"],
                    ),
                )
            self.rem_store.append_event(
                conn,
                "plan_submitted",
                request_id=request_id,
                plan_id=plan_id,
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason="awaiting_review",
                details={"plan_sha256": expected_sha, "plan_version": canon["plan_version"]},
                now_iso=now_iso,
            )

        return self.rem_store.get_plan(plan_id)  # type: ignore[return-value]

    def review_plan(
        self,
        plan_id: str,
        session_ctx: OperatorSessionContext,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Step 1 of two-step approval: review plan and issue one-time challenge (0 dispatch)."""
        now_dt = self._now(now)
        challenge_token = secrets.token_urlsafe(32)
        challenge_sha256 = _sha256_text(challenge_token)
        challenge_id = f"chg-{uuid.uuid4().hex[:16]}"

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self.rem_store.assert_runtime_writable(conn)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "review", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )

            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (plan_id,)).fetchone()
            if plan is None:
                raise ApprovalError("plan_not_found", f"Không tìm thấy plan {plan_id}", 404)
            if parse_utc(plan["expires_at"], "expires_at") <= now_dt:
                conn.execute(
                    "UPDATE remediation_plans SET status='expired', updated_at=? WHERE plan_id=? AND status IN ('awaiting_review','awaiting_confirmation')",
                    (now_iso, plan_id),
                )
                conn.commit()
                raise ApprovalError("plan_expired", "Plan đã hết hạn duyệt", 409)
            if plan["status"] != "awaiting_review":
                raise ApprovalError(
                    "invalid_state",
                    f"Chỉ plan ở trạng thái awaiting_review mới được review (hiện tại: {plan['status']})",
                    409,
                )

            changed = conn.execute(
                """UPDATE remediation_plans
                   SET status='awaiting_confirmation', reviewed_by=?, reviewed_role_version=?,
                       reviewed_at=?, updated_at=?
                   WHERE plan_id=? AND status='awaiting_review'""",
                (session_ctx.operator_id, session_ctx.role_version, now_iso, now_iso, plan_id),
            ).rowcount
            if changed != 1:
                raise ApprovalError("invalid_state", "Plan state conflict during review", 409)

            challenge_exp = min(now_dt + timedelta(seconds=CHALLENGE_TTL_SECONDS), parse_utc(plan["expires_at"], "expires_at"))
            challenge_exp_iso = format_utc(challenge_exp)

            conn.execute(
                """INSERT INTO approval_challenges(
                       challenge_id, plan_id, plan_sha256, operator_id, session_id, role_version,
                       challenge_sha256, status, created_at, expires_at, consumed_at, invalidated_at, invalidation_reason
                   ) VALUES(?,?,?,?,?,?,?,'active',?,?,NULL,NULL,'')""",
                (
                    challenge_id,
                    plan_id,
                    plan["plan_sha256"],
                    session_ctx.operator_id,
                    session_ctx.session_id,
                    session_ctx.role_version,
                    challenge_sha256,
                    now_iso,
                    challenge_exp_iso,
                ),
            )
            self.rem_store.append_event(
                conn,
                "plan_reviewed",
                request_id=plan["request_id"],
                plan_id=plan_id,
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason="challenge_issued",
                details={"challenge_id": challenge_id, "challenge_expires_at": challenge_exp_iso},
                now_iso=now_iso,
            )

        return {
            "plan_id": plan_id,
            "plan_sha256": plan["plan_sha256"],
            "status": "awaiting_confirmation",
            "challenge_id": challenge_id,
            "challenge_token": challenge_token,
            "challenge_expires_at": challenge_exp_iso,
        }

    def confirm_plan(
        self,
        *,
        plan_id: str,
        expected_plan_sha256: str,
        challenge_token: str,
        session_ctx: OperatorSessionContext,
        channel: str = "web_host",
        channel_event_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Step 2 atomic transaction: verify actor/step-up/hash/challenge, consume once, enqueue 1 execution."""
        if not isinstance(expected_plan_sha256, str) or not expected_plan_sha256:
            raise ApprovalError("plan_hash_mismatch", "Thiếu expected_plan_sha256", 400)
        if not isinstance(challenge_token, str) or not challenge_token:
            raise ApprovalError("invalid_challenge", "Thiếu challenge_token", 400)

        now_dt = self._now(now)
        event_id = channel_event_id or f"evt-{uuid.uuid4().hex[:16]}"
        challenge_digest = _sha256_text(challenge_token)

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self.rem_store.assert_runtime_writable(conn)

            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (plan_id,)).fetchone()
            if plan is None:
                raise ApprovalError("plan_not_found", f"Không tìm thấy plan {plan_id}", 404)

            effective_risk = plan["risk_level"]
            if bool(plan["requires_step_up"]) and effective_risk == "low":
                effective_risk = "medium"

            # Enforce operator permissions & server-owned risk step-up policy inside transaction.
            self._assert_fresh_operator_in_tx(
                conn,
                session_ctx,
                "confirm",
                risk_level=effective_risk,
                auth_service=self.auth_service,
                now_dt=now_dt,
            )
            self._assert_fresh_operator_in_tx(
                conn,
                session_ctx,
                "execute",
                risk_level="low",
                auth_service=self.auth_service,
                now_dt=now_dt,
            )

            # Channel/event deduplication (idempotent replay returns same execution if same actor & plan).
            inbox = conn.execute(
                "SELECT * FROM remediation_inbox WHERE channel=? AND event_id=?",
                (channel, event_id),
            ).fetchone()
            if inbox is not None:
                if inbox["plan_id"] != plan_id or inbox["actor_id"] != session_ctx.operator_id:
                    raise ApprovalError("replay_detected", "channel_event_id đã dùng cho actor/plan khác", 409)
                payload = json.loads(inbox["result_json"])
                payload["idempotent_replay"] = True
                return payload

            if plan["plan_sha256"] != expected_plan_sha256:
                raise ApprovalError("plan_hash_mismatch", "expected_plan_sha256 không khớp bản kế hoạch hiện tại", 409)

            if parse_utc(plan["expires_at"], "expires_at") <= now_dt:
                conn.execute(
                    "UPDATE remediation_plans SET status='expired', updated_at=? WHERE plan_id=? AND status IN ('awaiting_review','awaiting_confirmation')",
                    (now_iso, plan_id),
                )
                conn.execute(
                    "UPDATE approval_challenges SET status='expired', invalidated_at=?, invalidation_reason='plan_expired' WHERE plan_id=? AND status='active'",
                    (now_iso, plan_id),
                )
                conn.commit()
                raise ApprovalError("plan_expired", "Plan đã hết hạn trước khi confirm", 409)

            if plan["status"] != "awaiting_confirmation":
                raise ApprovalError(
                    "invalid_state",
                    f"Plan ở trạng thái '{plan['status']}', không thể confirm",
                    409,
                )

            if effective_risk in {"medium", "high"} and channel not in {"web_host", "web"}:
                raise ApprovalError(
                    "step_up_channel_required",
                    "Action yêu cầu step-up phải xác nhận trên trang duyệt web (web_host), không cho phép duyệt qua kênh yếu hơn",
                    403,
                )

            chg = conn.execute(
                "SELECT * FROM approval_challenges WHERE challenge_sha256=?",
                (challenge_digest,),
            ).fetchone()
            if chg is None or chg["plan_id"] != plan_id or chg["plan_sha256"] != expected_plan_sha256:
                raise ApprovalError("invalid_challenge", "Challenge không hợp lệ hoặc không thuộc plan này", 403)
            if chg["operator_id"] != session_ctx.operator_id or int(chg["role_version"]) != int(session_ctx.role_version):
                raise ApprovalError("challenge_actor_mismatch", "Challenge không khớp operator hoặc phiên quyền hiện tại", 403)
            if chg["status"] != "active":
                raise ApprovalError("challenge_consumed", f"Challenge không còn hiệu lực ({chg['status']})", 409)
            if chg["session_id"] and chg["session_id"] != session_ctx.session_id:
                raise ApprovalError("challenge_session_mismatch", "Challenge không khớp phiên đăng nhập hiện tại", 403)
            if parse_utc(chg["expires_at"], "challenge.expires_at") <= now_dt:
                conn.execute(
                    "UPDATE approval_challenges SET status='expired', invalidated_at=?, invalidation_reason='expired' WHERE challenge_id=?",
                    (now_iso, chg["challenge_id"]),
                )
                conn.commit()
                raise ApprovalError("challenge_expired", "Challenge đã hết hạn", 409)

            # CAS consume challenge & transition plan atomically.
            chg_updated = conn.execute(
                "UPDATE approval_challenges SET status='consumed', consumed_at=? WHERE challenge_id=? AND status='active'",
                (now_iso, chg["challenge_id"]),
            ).rowcount
            if chg_updated != 1:
                raise ApprovalError("challenge_consumed", "Challenge đã được tiêu thụ bởi luồng khác", 409)

            plan_updated = conn.execute(
                "UPDATE remediation_plans SET status='approved', updated_at=? WHERE plan_id=? AND status='awaiting_confirmation' AND plan_sha256=?",
                (now_iso, plan_id, expected_plan_sha256),
            ).rowcount
            if plan_updated != 1:
                raise ApprovalError("plan_state_conflict", "Plan đã thay đổi trạng thái trong lúc confirm", 409)

            exec_seconds = max(MIN_EXECUTION_DEADLINE_SECONDS, min(MAX_EXECUTION_DEADLINE_SECONDS, int(plan["max_execution_seconds"])))
            execution_deadline_at = format_utc(now_dt + timedelta(seconds=exec_seconds))
            approval_id = f"apr-{uuid.uuid4().hex[:16]}"
            execution_id = f"exec-{uuid.uuid4().hex[:16]}"
            grant_id = f"grw-{uuid.uuid4().hex[:16]}"

            conn.execute(
                """INSERT INTO plan_approvals(
                       approval_id, plan_id, plan_sha256, challenge_id, operator_id,
                       operator_role, role_version, channel, channel_event_id,
                       approved_at, execution_deadline_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    approval_id,
                    plan_id,
                    expected_plan_sha256,
                    chg["challenge_id"],
                    session_ctx.operator_id,
                    session_ctx.role,
                    session_ctx.role_version,
                    channel,
                    event_id,
                    now_iso,
                    execution_deadline_at,
                ),
            )
            conn.execute(
                """INSERT INTO remediation_executions(
                       execution_id, approval_id, plan_id, plan_sha256, request_id, target_agent_id,
                       status, execution_mode, lease_owner, lease_expires_at, deadline_at,
                       attempt_count, result_json, error_code, cleanup_required, cleanup_status,
                       cleanup_owner, cleanup_result_json, created_at, updated_at, finished_at
                   ) VALUES(?,?,?,?,?,?,'queued',?,NULL,NULL,?,0,'{}','',1,'pending','','{}',?,?,NULL)""",
                (
                    execution_id,
                    approval_id,
                    plan_id,
                    expected_plan_sha256,
                    plan["request_id"],
                    plan["target_agent_id"],
                    self.execution_mode,
                    execution_deadline_at,
                    now_iso,
                    now_iso,
                ),
            )

            first_step = conn.execute(
                "SELECT * FROM remediation_plan_steps WHERE plan_id=? ORDER BY step_index LIMIT 1",
                (plan_id,),
            ).fetchone()
            conn.execute(
                """INSERT INTO tool_grants(
                       grant_id, access_request_id, operator_id, request_id, tool_id, tool_version,
                       kind, schema_sha256, handler_sha256, policy_sha256, scope_json,
                       plan_sha256, max_uses, uses_consumed, revision, status, expires_at,
                       created_at, revoked_at, revoke_reason
                   ) VALUES(?,NULL,?,?,?,?, 'write',?,?,?,?,?,1,0,1,'active',?, ?,NULL,'')""",
                (
                    grant_id,
                    session_ctx.operator_id,
                    plan["request_id"],
                    first_step["action_id"],
                    first_step["action_version"],
                    first_step["schema_sha256"],
                    first_step["handler_sha256"],
                    first_step["policy_sha256"],
                    _canonical_json({"agent_id": plan["target_agent_id"], "plan_id": plan_id}),
                    expected_plan_sha256,
                    execution_deadline_at,
                    now_iso,
                ),
            )
            result_payload = {
                "approval_id": approval_id,
                "execution_id": execution_id,
                "write_grant_id": grant_id,
                "plan_id": plan_id,
                "plan_sha256": expected_plan_sha256,
                "status": "approved",
                "execution_status": "queued",
                "execution_mode": self.execution_mode,
                "execution_deadline_at": execution_deadline_at,
                "idempotent_replay": False,
            }
            conn.execute(
                """INSERT INTO remediation_inbox(
                       channel, event_id, actor_id, plan_id, outcome, result_json, created_at
                   ) VALUES(?,?,?,?,?,?,?)""",
                (channel, event_id, session_ctx.operator_id, plan_id, "approved", _canonical_json(result_payload), now_iso),
            )
            conn.execute(
                """INSERT INTO remediation_outbox(
                       event_id, revision, event_type, request_id, grant_id, plan_id, payload_json, status, created_at
                   ) VALUES(?,1,'plan_approved_resume',?,?,?,?,'pending',?)""",
                (
                    f"out-{uuid.uuid4().hex[:16]}",
                    plan["request_id"],
                    grant_id,
                    plan_id,
                    _canonical_json({
                        "event_type": "plan_approved_resume",
                        "plan_id": plan_id,
                        "plan_sha256": expected_plan_sha256,
                        "execution_id": execution_id,
                        "grant_id": grant_id,
                        "status": "approved",
                    }),
                    now_iso,
                ),
            )
            self.rem_store.append_event(
                conn,
                "plan_approved",
                request_id=plan["request_id"],
                plan_id=plan_id,
                execution_id=execution_id,
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason="two_step_confirmed",
                details={"approval_id": approval_id, "write_grant_id": grant_id},
                now_iso=now_iso,
            )
            return result_payload

    def reject_plan(
        self,
        plan_id: str,
        session_ctx: OperatorSessionContext,
        *,
        reason: str = "operator_rejected",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "review", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (plan_id,)).fetchone()
            if plan is None:
                raise ApprovalError("plan_not_found", f"Không tìm thấy plan {plan_id}", 404)
            changed = conn.execute(
                "UPDATE remediation_plans SET status='rejected', updated_at=? WHERE plan_id=? AND status IN ('awaiting_review','awaiting_confirmation')",
                (now_iso, plan_id),
            ).rowcount
            if changed != 1:
                raise ApprovalError("invalid_state", f"Không thể từ chối plan đang ở trạng thái {plan['status']}", 409)
            conn.execute(
                "UPDATE approval_challenges SET status='revoked', invalidated_at=?, invalidation_reason=? WHERE plan_id=? AND status='active'",
                (now_iso, str(reason)[:120], plan_id),
            )
            self.rem_store.append_event(
                conn,
                "plan_rejected",
                request_id=plan["request_id"],
                plan_id=plan_id,
                actor_id=session_ctx.operator_id,
                outcome="denied",
                reason=str(reason)[:120],
                now_iso=now_iso,
            )
        return {"plan_id": plan_id, "status": "rejected"}

    def revoke_plan(
        self,
        plan_id: str,
        session_ctx: OperatorSessionContext,
        *,
        reason: str = "operator_revoked",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "revoke", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (plan_id,)).fetchone()
            if plan is None:
                raise ApprovalError("plan_not_found", f"Không tìm thấy plan {plan_id}", 404)
            if plan["status"] in {"rejected", "superseded", "revoked", "expired"}:
                raise ApprovalError("invalid_state", f"Plan đã ở trạng thái kết thúc {plan['status']}", 409)
            conn.execute(
                "UPDATE remediation_plans SET status='revoked', updated_at=? WHERE plan_id=?",
                (now_iso, plan_id),
            )
            conn.execute(
                "UPDATE approval_challenges SET status='revoked', invalidated_at=?, invalidation_reason=? WHERE plan_id=? AND status='active'",
                (now_iso, str(reason)[:120], plan_id),
            )
            conn.execute(
                "UPDATE tool_grants SET status='revoked', revoked_at=?, revoke_reason=? WHERE plan_sha256=? AND status='active'",
                (now_iso, str(reason)[:120], plan["plan_sha256"]),
            )
            conn.execute(
                "UPDATE remediation_executions SET status='cancelled', updated_at=?, finished_at=? WHERE plan_id=? AND status='queued'",
                (now_iso, now_iso, plan_id),
            )
            self.rem_store.append_event(
                conn,
                "plan_revoked",
                request_id=plan["request_id"],
                plan_id=plan_id,
                actor_id=session_ctx.operator_id,
                outcome="enforced",
                reason=str(reason)[:120],
                now_iso=now_iso,
            )
        return {"plan_id": plan_id, "status": "revoked"}

    def build_plan_view(
        self,
        plan_id: str,
        session_ctx: OperatorSessionContext,
        *,
        remediation_enabled: bool,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Strictly read-only enriched plan DTO for web approval UI (0 mutations, 0 secrets)."""
        plan = self.rem_store.get_plan(plan_id)
        if plan is None:
            return None

        now_dt = self._now(now)
        canon = plan.get("canonical_payload") or {}
        pres = plan.get("presentation") or {}
        runtime = self.rem_store.get_runtime_state()
        perms = ROLE_PERMISSIONS.get(session_ctx.role, frozenset())

        # Version diff vs preceding plan version in same request
        prev = self.rem_store.get_previous_plan(plan["request_id"], int(plan["plan_version"]))
        version_diff = None
        if prev is not None:
            cmp_res = compare_plans_for_reapproval(prev, plan)
            prev_canon = prev.get("canonical_payload") or {}
            changes = []
            for key in ("target", "risk_level", "requires_step_up", "expires_at_utc", "evidence_snapshot_sha256", "steps"):
                if prev_canon.get(key) != canon.get(key):
                    changes.append({
                        "field": key,
                        "previous": prev_canon.get(key),
                        "current": canon.get(key),
                    })
            version_diff = {
                "previous_plan_id": prev["plan_id"],
                "previous_plan_version": prev["plan_version"],
                "previous_plan_sha256": prev["plan_sha256"],
                "previous_status": prev["status"],
                "requires_reapproval": cmp_res["requires_reapproval"],
                "changed_fields": cmp_res["changed_fields"],
                "changes": changes,
            }

        # Effects & Rollback derived strictly from canonical payload & catalog
        effects = []
        rollback_steps = []
        for step in canon.get("steps") or []:
            action_id = step.get("action_id", "")
            expected_effect = ""
            try:
                spec = self.registry.get_action(action_id)
                expected_effect = spec.expected_effect
            except Exception:
                expected_effect = ""
            effects.append({
                "step_index": step.get("step_index"),
                "action_id": action_id,
                "action_version": step.get("action_version"),
                "parameters": copy.deepcopy(step.get("parameters") or {}),
                "expected_effect": expected_effect,
                "script_name": step.get("script_name"),
                "script_sha256": step.get("script_sha256"),
                "preconditions": list(step.get("preconditions") or []),
                "verifier": copy.deepcopy(step.get("verifier") or {}),
            })
            rollback_steps.append({
                "step_index": step.get("step_index"),
                "action_id": action_id,
                "rollback": copy.deepcopy(step.get("rollback") or {}),
            })

        ex = plan.get("execution")
        execution_cleanup = None
        if isinstance(ex, dict):
            execution_cleanup = {
                "execution_id": ex.get("execution_id"),
                "status": ex.get("status"),
                "cleanup_required": bool(ex.get("cleanup_required")),
                "cleanup_status": ex.get("cleanup_status"),
                "cleanup_owner": ex.get("cleanup_owner"),
                "cleanup_result": copy.deepcopy(ex.get("cleanup_result") or {}),
                "error_code": ex.get("error_code"),
            }

        # Missing evidence & advisory freshness notices (read-only)
        missing_evidence: list[dict[str, str]] = []
        if not canon.get("evidence_snapshot_sha256"):
            missing_evidence.append({
                "code": "missing_snapshot_hash",
                "vi": "Thiếu evidence_snapshot_sha256 trong canonical payload.",
                "en": "Missing evidence_snapshot_sha256 in canonical payload.",
            })
        if not (canon.get("evidence_refs") or []):
            missing_evidence.append({
                "code": "missing_evidence_refs",
                "vi": "Chưa có receipt điều tra đã xác minh cho kế hoạch này.",
                "en": "No verified investigation receipts attached to this plan.",
            })
        for item in pres.get("missing_evidence") or []:
            if isinstance(item, str) and item.strip():
                missing_evidence.append({
                    "code": "presentation_gap",
                    "vi": item.strip(),
                    "en": item.strip(),
                })
        # Evidence freshness mirrors RemediationWorker's preflight rule (#47):
        # age is measured from plan creation and dispatch is refused once it
        # exceeds max_evidence_age_seconds.
        evidence_freshness = None
        max_age = self.max_evidence_age_seconds
        created_iso = canon.get("created_at_utc")
        if isinstance(created_iso, str) and created_iso:
            created_dt = parse_utc(created_iso, "created_at_utc")
            age = (now_dt - created_dt).total_seconds()
            stale = age > max_age
            evidence_freshness = {
                "max_age_seconds": max_age,
                "created_at_utc": format_utc(created_dt),
                "fresh_until_utc": format_utc(created_dt + timedelta(seconds=max_age)),
                "age_seconds": int(age),
                "remaining_seconds": max(0, int(max_age - age)),
                "stale": stale,
            }
            awaiting_dispatch = plan["status"] in {"awaiting_review", "awaiting_confirmation"} or (
                isinstance(ex, dict) and ex.get("status") == "queued"
            )
            if stale and awaiting_dispatch:
                missing_evidence.append({
                    "code": "evidence_stale",
                    "vi": (
                        f"Bằng chứng đã quá hạn: tạo cách đây {int(age)}s, ngưỡng {max_age}s. Worker sẽ dừng ở "
                        "paused_for_reapproval (evidence_stale) và không thực thi; hãy chạy lại điều tra rồi nộp plan mới."
                    ),
                    "en": (
                        f"Evidence is stale: created {int(age)}s ago, limit {max_age}s. The worker will stop at "
                        "paused_for_reapproval (evidence_stale) without dispatching; re-run the investigation and submit a new plan."
                    ),
                })
        if isinstance(ex, dict) and ex.get("status") == "paused_for_reapproval" and ex.get("error_code") == "evidence_stale":
            missing_evidence.append({
                "code": "execution_evidence_stale",
                "vi": (
                    f"Execution {ex.get('execution_id')} dừng ở paused_for_reapproval (evidence_stale), chưa thực thi gì. "
                    "Chạy lại điều tra để có evidence mới, nộp plan_version tiếp theo cùng request_id rồi duyệt lại ngay."
                ),
                "en": (
                    f"Execution {ex.get('execution_id')} stopped at paused_for_reapproval (evidence_stale); nothing was dispatched. "
                    "Re-run the investigation for fresh evidence, submit the next plan_version for the same request_id, and approve it promptly."
                ),
            })

        reapproval_conditions = {
            "vi": [
                "Đổi target agent, target IP hoặc inventory_revision.",
                "Đổi action, tham số source_ip/ttl_seconds, thứ tự bước hoặc hash script/policy/schema.",
                "Tăng mức rủi ro (risk_level) hoặc bổ sung yêu cầu step-up.",
                "Kế hoạch hết hạn (expiry), bị thu hồi (revoke), thay thế (superseded) hoặc đổi role_version operator.",
                "Worker preflight phát hiện state drift hoặc bằng chứng quá hạn / mâu thuẫn.",
            ],
            "en": [
                "Target agent, target IP, or inventory_revision changes.",
                "Action, parameters (source_ip/ttl_seconds), step order, or script/policy/schema hash changes.",
                "Risk level escalates or step-up requirement is added.",
                "Plan expires, is revoked/superseded, or operator role_version changes.",
                "Worker preflight detects target state drift or stale/contradictory evidence.",
            ],
        }

        effective_risk = plan["risk_level"]
        if bool(plan["requires_step_up"]) and effective_risk == "low":
            effective_risk = "medium"
        reauth_window = int(self.auth_service.config["reauth_window_seconds"])
        reauth_satisfied = False
        reauth_expires_at = None
        if session_ctx.reauth_at:
            reauth_dt = parse_utc(session_ctx.reauth_at, "reauth_at")
            reauth_exp_dt = reauth_dt + timedelta(seconds=reauth_window)
            reauth_expires_at = format_utc(reauth_exp_dt)
            if now_dt - reauth_dt <= timedelta(seconds=reauth_window):
                reauth_satisfied = True

        step_up_policy = {
            "risk_level": plan["risk_level"],
            "requires_step_up": bool(plan["requires_step_up"]),
            "effective_risk": effective_risk,
            "supported": effective_risk != "high",
            "allowed_channels": ["web_host"] if effective_risk in {"medium", "high"} else ["web_host"],
            "reauth_satisfied": reauth_satisfied,
            "reauth_at": session_ctx.reauth_at,
            "reauth_expires_at": reauth_expires_at,
            "reauth_window_seconds": reauth_window,
        }

        chg_meta = self.rem_store.get_active_challenge_meta(plan_id)
        active_challenge = {
            "present": chg_meta is not None,
            "challenge_id": chg_meta["challenge_id"] if chg_meta else None,
            "expires_at": chg_meta["expires_at"] if chg_meta else None,
            "operator_id": chg_meta["operator_id"] if chg_meta else None,
            "matches_current_session": bool(
                chg_meta
                and chg_meta["operator_id"] == session_ctx.operator_id
                and (not chg_meta["session_id"] or chg_meta["session_id"] == session_ctx.session_id)
                and int(chg_meta["role_version"]) == int(session_ctx.role_version)
            ),
        }

        is_expired = parse_utc(plan["expires_at"], "expires_at") <= now_dt
        writable = not runtime["kill_switch_active"] and not runtime["recovery_required"]
        status = plan["status"]
        allowed_actions = {
            "can_review": bool(writable and not is_expired and status == "awaiting_review" and "review" in perms),
            "can_confirm": bool(
                remediation_enabled
                and writable
                and not is_expired
                and status == "awaiting_confirmation"
                and effective_risk != "high"
                and "confirm" in perms
                and "execute" in perms
            ),
            "can_reject": bool(status in {"awaiting_review", "awaiting_confirmation"} and "review" in perms),
            "can_revoke": bool(status not in {"rejected", "superseded", "revoked", "expired"} and "revoke" in perms),
            "is_expired": is_expired,
        }

        enriched = dict(plan)
        enriched["version_diff"] = version_diff
        enriched["effects"] = effects
        enriched["rollback"] = {
            "steps": rollback_steps,
            "execution_cleanup": execution_cleanup,
        }
        # #65 L14: người duyệt phải thấy bằng chứng nào cho phép plan (snapshot + receipt), chỉ đọc.
        enriched["evidence"] = {
            "snapshot_sha256": canon.get("evidence_snapshot_sha256") or "",
            "refs": [
                {
                    "receipt_id": str(ref.get("receipt_id") or ""),
                    "receipt_sha256": str(ref.get("receipt_sha256") or ""),
                    "tool_id": str(ref.get("tool_id") or ""),
                    "tool_version": str(ref.get("tool_version") or ""),
                }
                for ref in (canon.get("evidence_refs") or [])
                if isinstance(ref, dict)
            ],
        }
        enriched["missing_evidence"] = missing_evidence
        enriched["evidence_freshness"] = evidence_freshness
        enriched["reapproval_conditions"] = reapproval_conditions
        enriched["step_up_policy"] = step_up_policy
        enriched["active_challenge"] = active_challenge
        enriched["allowed_actions"] = allowed_actions
        return enriched

    def expire_stale(self, *, now: datetime | None = None) -> dict[str, int]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            plans = conn.execute(
                "UPDATE remediation_plans SET status='expired', updated_at=? WHERE status IN ('awaiting_review','awaiting_confirmation') AND expires_at <= ?",
                (now_iso, now_iso),
            ).rowcount
            challenges = conn.execute(
                "UPDATE approval_challenges SET status='expired', invalidated_at=?, invalidation_reason='expired' WHERE status='active' AND expires_at <= ?",
                (now_iso, now_iso),
            ).rowcount
            grants = conn.execute(
                "UPDATE tool_grants SET status='expired', revoked_at=?, revoke_reason='expired' WHERE status='active' AND expires_at <= ?",
                (now_iso, now_iso),
            ).rowcount
            executions = conn.execute(
                "UPDATE remediation_executions SET status='expired', updated_at=?, finished_at=? WHERE status='queued' AND deadline_at <= ?",
                (now_iso, now_iso, now_iso),
            ).rowcount
        return {
            "expired_plans": int(plans),
            "expired_challenges": int(challenges),
            "expired_grants": int(grants),
            "expired_executions": int(executions),
        }

    def activate_kill_switch(
        self,
        session_ctx: OperatorSessionContext,
        *,
        reason: str = "emergency_stop",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "emergency_stop", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            conn.execute(
                "UPDATE remediation_runtime_state SET kill_switch_active=1, kill_switch_reason=?, updated_at=? WHERE singleton=1",
                (str(reason)[:120], now_iso),
            )
            conn.execute(
                "UPDATE remediation_executions SET status='cancelled', updated_at=?, finished_at=? WHERE status='queued'",
                (now_iso, now_iso),
            )
            conn.execute(
                "UPDATE tool_grants SET status='revoked', revoked_at=?, revoke_reason='kill_switch' WHERE status='active'",
                (now_iso,),
            )
            self.rem_store.append_event(
                conn,
                "kill_switch_activated",
                actor_id=session_ctx.operator_id,
                outcome="enforced",
                reason=str(reason)[:120],
                now_iso=now_iso,
            )
        return self.rem_store.get_runtime_state()

    def clear_kill_switch(
        self,
        session_ctx: OperatorSessionContext,
        *,
        reason: str = "operator_cleared",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "emergency_stop", risk_level="medium", auth_service=self.auth_service, now_dt=now_dt,
            )
            conn.execute(
                "UPDATE remediation_runtime_state SET kill_switch_active=0, kill_switch_reason='', updated_at=? WHERE singleton=1",
                (now_iso,),
            )
            self.rem_store.append_event(
                conn,
                "kill_switch_cleared",
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason=str(reason)[:120],
                now_iso=now_iso,
            )
        return self.rem_store.get_runtime_state()

    def reconcile_recovery(
        self,
        session_ctx: OperatorSessionContext,
        *,
        note: str = "reconciled",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "admin_settings", risk_level="medium", auth_service=self.auth_service, now_dt=now_dt,
            )
            # Mark any ambiguous running jobs from before backup restore as uncertain needing cleanup check.
            conn.execute(
                "UPDATE remediation_executions SET status='uncertain', error_code='restore_interrupted', updated_at=? WHERE status='running'",
                (now_iso,),
            )
            conn.execute(
                "UPDATE remediation_dispatch_journal SET phase='uncertain', error_code='restore_interrupted', updated_at=? WHERE phase IN ('intent_recorded','dispatched')",
                (now_iso,),
            )
            conn.execute(
                "UPDATE remediation_resource_locks SET status='uncertain_hold', updated_at=? WHERE status='locked'",
                (now_iso,),
            )
            conn.execute(
                "UPDATE remediation_runtime_state SET recovery_required=0, recovery_reason='', updated_at=? WHERE singleton=1",
                (now_iso,),
            )
            self.rem_store.append_event(
                conn,
                "recovery_reconciled",
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason=str(note)[:120],
                now_iso=now_iso,
            )
        return self.rem_store.get_runtime_state()

    # ---------- Dynamic Tool Grant Workflows ----------

    def request_tool_access(
        self,
        *,
        binding: McpCallerBinding,
        tool_id: str,
        scope: dict[str, Any],
        reason: str,
        evidence_refs: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        binding.verify(now=now_dt)
        if not isinstance(scope, dict):
            raise ApprovalError("scope_violation", "scope phải là object", 403)
        if scope.get("request_id") not in (None, binding.request_id):
            raise ApprovalError("scope_violation", "Không được xin quyền cho request_id khác", 403)
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 30 <= ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise ApprovalError("invalid_parameters", "ttl_seconds không hợp lệ", 400)

        catalog = self.registry.unified_catalog()
        tool_meta = catalog.get(tool_id)
        if tool_meta is None:
            raise ApprovalError(
                "needs_tool_development",
                f"Tool '{str(tool_id)[:64]}' chưa có handler được kiểm duyệt trong catalog",
                400,
            )
        if tool_meta["kind"] == "write":
            raise ApprovalError(
                "needs_plan",
                "Tool ghi không được cấp riêng lẻ; phải dùng propose_remediation và duyệt kế hoạch 2 bước",
                409,
            )

        normalized_scope = copy.deepcopy(scope)
        normalized_scope["request_id"] = binding.request_id
        scope_json = _canonical_json(normalized_scope)
        idem = idempotency_key or _sha256_text(f"{binding.operator_id}:{binding.request_id}:{tool_id}:{scope_json}")

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            op = conn.execute(
                "SELECT role, role_version, disabled FROM operator_identities WHERE operator_id=?",
                (binding.operator_id,),
            ).fetchone()
            if op is None or op["disabled"] or int(op["role_version"]) != int(binding.role_version):
                raise OperatorAuthError("role_changed", "Binding operator không còn hợp lệ", 401)
            if "request_tool" not in ROLE_PERMISSIONS.get(op["role"], frozenset()):
                raise OperatorAuthError("forbidden_role", f"Role {op['role']} không được xin cấp tool", 403)

            existing_idem = conn.execute(
                "SELECT * FROM tool_access_requests WHERE idempotency_key=?",
                (idem,),
            ).fetchone()
            if existing_idem is not None:
                res = dict(existing_idem)
                res["scope"] = json.loads(res.pop("scope_json"))
                res["evidence_refs"] = json.loads(res.pop("evidence_refs_json"))
                res["deduplicated"] = True
                return res

            # Repeated denied request for the same (request, operator, tool, scope) returns existing denial cleanly.
            denied_prev = conn.execute(
                "SELECT * FROM tool_access_requests WHERE request_id=? AND operator_id=? AND tool_id=? AND scope_json=? AND status='denied' ORDER BY created_at DESC LIMIT 1",
                (binding.request_id, binding.operator_id, tool_id, scope_json),
            ).fetchone()
            if denied_prev is not None:
                res = dict(denied_prev)
                res["scope"] = json.loads(res.pop("scope_json"))
                res["evidence_refs"] = json.loads(res.pop("evidence_refs_json"))
                res["deduplicated_denial"] = True
                return res

            req_row = conn.execute("SELECT request_id FROM remediation_requests WHERE request_id=?", (binding.request_id,)).fetchone()
            expires_iso = format_utc(now_dt + timedelta(seconds=ttl_seconds))
            if req_row is None:
                conn.execute(
                    """INSERT INTO remediation_requests(
                           request_id, agent_id, created_by, status, scope_json, deadline_at, created_at, updated_at
                       ) VALUES(?,?,?,'awaiting_tool_approval',?,?,?,?)""",
                    (
                        binding.request_id,
                        str(normalized_scope.get("agent_id") or "000"),
                        binding.operator_id,
                        scope_json,
                        expires_iso,
                        now_iso,
                        now_iso,
                    ),
                )

            access_request_id = f"tar-{uuid.uuid4().hex[:16]}"
            conn.execute(
                """INSERT INTO tool_access_requests(
                       access_request_id, idempotency_key, request_id, operator_id, tool_id, tool_version,
                       kind, scope_json, reason, evidence_refs_json, status, decision_reason,
                       decided_by, decided_at, expires_at, created_at, updated_at
                   ) VALUES(?,?,?,?,?,?,'read',?,?,?,'pending','',NULL,NULL,?,?,?)""",
                (
                    access_request_id,
                    idem,
                    binding.request_id,
                    binding.operator_id,
                    tool_meta["tool_id"],
                    tool_meta["version"],
                    scope_json,
                    str(reason or "")[:240],
                    _canonical_json(evidence_refs or []),
                    expires_iso,
                    now_iso,
                    now_iso,
                ),
            )
            self.rem_store.append_event(
                conn,
                "tool_access_requested",
                request_id=binding.request_id,
                actor_id=binding.operator_id,
                outcome="pending",
                reason=tool_id,
                details={"access_request_id": access_request_id},
                now_iso=now_iso,
            )

        out = self.rem_store.get_tool_access_request(access_request_id)
        assert out is not None
        out["deduplicated"] = False
        return out

    def decide_tool_access(
        self,
        *,
        access_request_id: str,
        decision: str,
        session_ctx: OperatorSessionContext,
        max_uses: int = 1,
        ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
        reason: str = "",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if decision not in {"grant", "deny"}:
            raise ApprovalError("invalid_parameters", "decision phải là 'grant' hoặc 'deny'", 400)
        if isinstance(max_uses, bool) or not isinstance(max_uses, int) or not 1 <= max_uses <= 6:
            raise ApprovalError("invalid_parameters", "max_uses phải nằm trong 1..6", 400)
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise ApprovalError("invalid_parameters", "ttl_seconds không hợp lệ", 400)

        now_dt = self._now(now)
        catalog = self.registry.unified_catalog()

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "grant_tool", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            req = conn.execute(
                "SELECT * FROM tool_access_requests WHERE access_request_id=?",
                (access_request_id,),
            ).fetchone()
            if req is None:
                raise ApprovalError("access_request_not_found", "Không tìm thấy tool access request", 404)
            if req["status"] != "pending":
                raise ApprovalError("invalid_state", f"Request không ở trạng thái pending ({req['status']})", 409)
            if parse_utc(req["expires_at"], "expires_at") <= now_dt:
                conn.execute(
                    "UPDATE tool_access_requests SET status='expired', updated_at=? WHERE access_request_id=?",
                    (now_iso, access_request_id),
                )
                conn.commit()
                raise ApprovalError("access_request_expired", "Tool access request đã hết hạn", 409)

            if req["kind"] == "write":
                raise ApprovalError(
                    "write_grant_requires_plan_confirm",
                    "Không cấp tool ghi bằng grant đơn lẻ; phải duyệt plan",
                    403,
                )

            if decision == "deny":
                conn.execute(
                    """UPDATE tool_access_requests
                       SET status='denied', decision_reason=?, decided_by=?, decided_at=?, updated_at=?
                       WHERE access_request_id=? AND status='pending'""",
                    (str(reason or "denied_by_reviewer")[:200], session_ctx.operator_id, now_iso, now_iso, access_request_id),
                )
                self.rem_store.append_event(
                    conn,
                    "tool_access_denied",
                    request_id=req["request_id"],
                    actor_id=session_ctx.operator_id,
                    outcome="denied",
                    reason=str(reason or "denied_by_reviewer")[:120],
                    details={"access_request_id": access_request_id, "tool_id": req["tool_id"]},
                    now_iso=now_iso,
                )
                return {"access_request_id": access_request_id, "status": "denied", "grant": None}

            self.rem_store.assert_runtime_writable(conn)
            tool_meta = catalog.get(req["tool_id"])
            if tool_meta is None or tool_meta["kind"] != "read":
                raise ApprovalError("needs_tool_development", "Tool không còn hợp lệ trong catalog", 400)

            changed = conn.execute(
                """UPDATE tool_access_requests
                   SET status='granted', decision_reason=?, decided_by=?, decided_at=?, updated_at=?
                   WHERE access_request_id=? AND status='pending'""",
                (str(reason or "granted")[:200], session_ctx.operator_id, now_iso, now_iso, access_request_id),
            ).rowcount
            if changed != 1:
                raise ApprovalError("invalid_state", "Tool access request state conflict", 409)

            grant_id = f"grr-{uuid.uuid4().hex[:16]}"
            grant_exp = format_utc(now_dt + timedelta(seconds=ttl_seconds))
            conn.execute(
                """INSERT INTO tool_grants(
                       grant_id, access_request_id, operator_id, request_id, tool_id, tool_version,
                       kind, schema_sha256, handler_sha256, policy_sha256, scope_json, plan_sha256,
                       max_uses, uses_consumed, revision, status, expires_at, created_at, revoked_at, revoke_reason
                   ) VALUES(?,?,?,?,?,?,'read',?,?,?,?,'',?,0,1,'active',?,?,NULL,'')""",
                (
                    grant_id,
                    access_request_id,
                    req["operator_id"],
                    req["request_id"],
                    tool_meta["tool_id"],
                    tool_meta["version"],
                    tool_meta["schema_sha256"],
                    tool_meta["handler_sha256"],
                    tool_meta["policy_sha256"],
                    req["scope_json"],
                    max_uses,
                    grant_exp,
                    now_iso,
                ),
            )
            conn.execute(
                """INSERT INTO remediation_outbox(
                       event_id, revision, event_type, request_id, grant_id, plan_id, payload_json, status, created_at
                   ) VALUES(?,1,'tool_grant_committed',?,?, '', ?, 'pending', ?)""",
                (
                    f"out-{uuid.uuid4().hex[:16]}",
                    req["request_id"],
                    grant_id,
                    _canonical_json({
                        "event_type": "tool_grant_committed",
                        "request_id": req["request_id"],
                        "grant_id": grant_id,
                        "tool_id": tool_meta["tool_id"],
                        "revision": 1,
                    }),
                    now_iso,
                ),
            )
            self.rem_store.append_event(
                conn,
                "tool_access_granted",
                request_id=req["request_id"],
                actor_id=session_ctx.operator_id,
                outcome="allowed",
                reason=tool_meta["tool_id"],
                details={"access_request_id": access_request_id, "grant_id": grant_id, "max_uses": max_uses},
                now_iso=now_iso,
            )

        return {
            "access_request_id": access_request_id,
            "status": "granted",
            "grant": self.rem_store.get_tool_grant(grant_id),
        }

    def revoke_tool_grant(
        self,
        grant_id: str,
        session_ctx: OperatorSessionContext,
        *,
        reason: str = "operator_revoked",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self._assert_fresh_operator_in_tx(
                conn, session_ctx, "revoke", risk_level="low", auth_service=self.auth_service, now_dt=now_dt,
            )
            grant = conn.execute("SELECT * FROM tool_grants WHERE grant_id=?", (grant_id,)).fetchone()
            if grant is None:
                raise ApprovalError("grant_not_found", "Không tìm thấy tool grant", 404)
            conn.execute(
                "UPDATE tool_grants SET status='revoked', revoked_at=?, revoke_reason=? WHERE grant_id=? AND status='active'",
                (now_iso, str(reason)[:120], grant_id),
            )
            self.rem_store.append_event(
                conn,
                "tool_grant_revoked",
                request_id=grant["request_id"],
                actor_id=session_ctx.operator_id,
                outcome="enforced",
                reason=str(reason)[:120],
                details={"grant_id": grant_id, "tool_id": grant["tool_id"]},
                now_iso=now_iso,
            )
        return self.rem_store.get_tool_grant(grant_id)  # type: ignore[return-value]

    def claim_tool_grant_usage(
        self,
        *,
        grant_id: str,
        binding: McpCallerBinding,
        tool_id: str,
        current_digests: dict[str, str],
        invocation_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now(now)
        binding.verify(now=now_dt)

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self.rem_store.assert_runtime_writable(conn)

            grant = conn.execute("SELECT * FROM tool_grants WHERE grant_id=?", (grant_id,)).fetchone()
            if grant is None:
                raise ApprovalError("grant_not_found", "Không tìm thấy tool grant", 403)
            if grant["operator_id"] != binding.operator_id or grant["request_id"] != binding.request_id:
                raise ApprovalError("scope_violation", "Grant không thuộc operator hoặc request hiện tại", 403)
            if grant["tool_id"] != tool_id:
                raise ApprovalError("scope_violation", "Grant không áp dụng cho tool này", 403)
            if grant["status"] != "active":
                raise ApprovalError("grant_inactive", f"Grant không còn hiệu lực ({grant['status']})", 403)
            if parse_utc(grant["expires_at"], "grant.expires_at") <= now_dt:
                conn.execute(
                    "UPDATE tool_grants SET status='expired', revoked_at=?, revoke_reason='expired' WHERE grant_id=?",
                    (now_iso, grant_id),
                )
                conn.commit()
                raise ApprovalError("grant_expired", "Tool grant đã hết hạn", 403)

            for key in ("schema_sha256", "handler_sha256", "policy_sha256"):
                if current_digests.get(key) != grant[key]:
                    raise ApprovalError("grant_digest_mismatch", f"Tool digest thay đổi ({key}); thu hồi hiệu lực grant", 409)

            op = conn.execute(
                "SELECT role_version, disabled FROM operator_identities WHERE operator_id=?",
                (binding.operator_id,),
            ).fetchone()
            if op is None or op["disabled"] or int(op["role_version"]) != int(binding.role_version):
                raise OperatorAuthError("role_changed", "Operator identity/role thay đổi", 401)

            dup = conn.execute(
                "SELECT id FROM tool_grant_usage WHERE invocation_id=?",
                (invocation_id,),
            ).fetchone()
            if dup is not None:
                raise ApprovalError("duplicate_invocation", "invocation_id đã tiêu thụ lượt dùng trước đó", 409)

            updated = conn.execute(
                """UPDATE tool_grants
                   SET uses_consumed = uses_consumed + 1,
                       status = CASE WHEN uses_consumed + 1 >= max_uses THEN 'exhausted' ELSE 'active' END
                   WHERE grant_id=? AND status='active' AND uses_consumed < max_uses""",
                (grant_id,),
            ).rowcount
            if updated != 1:
                raise ApprovalError("grant_exhausted", "Tool grant đã hết lượt dùng (CAS)", 409)

            conn.execute(
                "INSERT INTO tool_grant_usage(grant_id, invocation_id, tool_id, created_at) VALUES(?,?,?,?)",
                (grant_id, invocation_id, tool_id, now_iso),
            )
            self.rem_store.append_event(
                conn,
                "tool_grant_used",
                request_id=binding.request_id,
                actor_id=binding.operator_id,
                outcome="allowed",
                reason=tool_id,
                details={"grant_id": grant_id, "invocation_id": invocation_id},
                now_iso=now_iso,
            )

        return self.rem_store.get_tool_grant(grant_id)  # type: ignore[return-value]


class FakeRemediationExecutor:
    """R2 mock worker consuming approved execution records using ServiceIdentity only."""

    def __init__(
        self,
        rem_store: RemediationStore,
        registry: ActionRegistry,
        worker_identity: ServiceIdentity,
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self.rem_store = rem_store
        self.registry = registry
        self.worker_identity = worker_identity
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.invocations: list[dict[str, Any]] = []
        self.cleanup_invocations: list[dict[str, Any]] = []

    def _now(self, now: datetime | None = None) -> datetime:
        return parse_utc(now if now is not None else self._clock(), "now")

    def claim_and_execute(
        self,
        execution_id: str,
        *,
        lease_seconds: int = 60,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        self.worker_identity.assert_capability("execute_approved_plan")
        now_dt = self._now(now)

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            self.rem_store.assert_runtime_writable(conn)

            row = conn.execute("SELECT * FROM remediation_executions WHERE execution_id=?", (execution_id,)).fetchone()
            if row is None:
                raise ApprovalError("execution_not_found", "Không tìm thấy execution", 404)
            if row["status"] != "queued":
                raise ApprovalError("already_claimed", f"Execution đang ở trạng thái {row['status']}", 409)
            if parse_utc(row["deadline_at"], "deadline_at") <= now_dt:
                conn.execute(
                    "UPDATE remediation_executions SET status='expired', error_code='deadline_expired', updated_at=?, finished_at=? WHERE execution_id=? AND status='queued'",
                    (now_iso, now_iso, execution_id),
                )
                conn.commit()
                raise ApprovalError("execution_expired", "Execution deadline đã hết hạn", 409)

            plan = conn.execute("SELECT * FROM remediation_plans WHERE plan_id=?", (row["plan_id"],)).fetchone()
            if plan is None or plan["status"] != "approved" or plan["plan_sha256"] != row["plan_sha256"]:
                raise ApprovalError("approval_invalidated", "Kế hoạch không còn trạng thái approved hợp lệ", 409)

            lease_exp = format_utc(now_dt + timedelta(seconds=lease_seconds))
            claimed = conn.execute(
                """UPDATE remediation_executions
                   SET status='running', lease_owner=?, lease_expires_at=?,
                       attempt_count=attempt_count+1, updated_at=?
                   WHERE execution_id=? AND status='queued'""",
                (self.worker_identity.service_id, lease_exp, now_iso, execution_id),
            ).rowcount
            if claimed != 1:
                raise ApprovalError("already_claimed", "Worker khác đã claim execution này (CAS)", 409)

            steps = conn.execute(
                "SELECT * FROM remediation_plan_steps WHERE plan_id=? ORDER BY step_index",
                (row["plan_id"],),
            ).fetchall()
            step_rows = [dict(s) for s in steps]

        # Run fake dry-run adapter outside write lock and persist terminal result.
        step_results = []
        for step in step_rows:
            params = json.loads(step["parameters_json"])
            adapter = self.registry.get_fake_adapter(step["action_id"])
            res = adapter.execute(
                execution_id=execution_id,
                target_agent_id=row["target_agent_id"],
                source_ip=params["source_ip"],
                ttl_seconds=params["ttl_seconds"],
                idempotency_key=step["idempotency_key"],
            )
            step_results.append(res)
            self.invocations.append(copy.deepcopy({"execution_id": execution_id, **res}))

        finished_dt = self._now(now)
        with self.rem_store.tx_with_busy_retry() as conn:
            finished_iso = self.rem_store.check_and_advance_clock(conn, finished_dt)
            conn.execute(
                """UPDATE remediation_executions
                   SET status='succeeded', result_json=?, cleanup_owner=?, updated_at=?, finished_at=?
                   WHERE execution_id=? AND status='running' AND lease_owner=?""",
                (
                    _canonical_json({"steps": step_results, "execution_mode": "fake_dry_run", "simulated": True}),
                    self.worker_identity.service_id,
                    finished_iso,
                    finished_iso,
                    execution_id,
                    self.worker_identity.service_id,
                ),
            )
            self.rem_store.append_event(
                conn,
                "execution_fake_completed",
                request_id=row["request_id"],
                plan_id=row["plan_id"],
                execution_id=execution_id,
                actor_id=self.worker_identity.service_id,
                outcome="allowed",
                reason="fake_dry_run",
                details={"step_count": len(step_results)},
                now_iso=finished_iso,
            )

        return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]

    def run_cleanup(self, execution_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        """Cleanup owned fake resource; intentionally permitted even after grant expiry/revoke/kill-switch."""
        self.worker_identity.assert_capability("reconcile_cleanup")
        now_dt = self._now(now)

        row = self.rem_store.get_execution(execution_id)
        if row is None:
            raise ApprovalError("execution_not_found", "Không tìm thấy execution", 404)
        if row["cleanup_owner"] and row["cleanup_owner"] != self.worker_identity.service_id:
            raise ApprovalError("cleanup_owner_mismatch", "Worker không sở hữu cleanup resource này", 403)
        if row["cleanup_status"] == "completed":
            return row

        steps = (row.get("result") or {}).get("steps") or []
        rollback_results = []
        adapter = self.registry.get_fake_adapter("block_source_ip_temporary")
        for step_res in steps:
            rb = adapter.rollback(
                execution_id=execution_id,
                resource_handle=step_res.get("resource_handle", f"fake-ar:{execution_id}"),
                target_agent_id=row["target_agent_id"],
                source_ip=step_res.get("source_ip", "0.0.0.0"),
            )
            rollback_results.append(rb)
            self.cleanup_invocations.append(copy.deepcopy(rb))

        with self.rem_store.tx_with_busy_retry() as conn:
            now_iso = self.rem_store.check_and_advance_clock(conn, now_dt)
            conn.execute(
                """UPDATE remediation_executions
                   SET cleanup_status='completed', cleanup_result_json=?, updated_at=?
                   WHERE execution_id=?""",
                (_canonical_json({"rollbacks": rollback_results}), now_iso, execution_id),
            )
            self.rem_store.append_event(
                conn,
                "execution_cleanup_completed",
                request_id=row["request_id"],
                plan_id=row["plan_id"],
                execution_id=execution_id,
                actor_id=self.worker_identity.service_id,
                outcome="allowed",
                reason="cleanup_preserved_post_expiry",
                details={"rollbacks": len(rollback_results)},
                now_iso=now_iso,
            )

        return self.rem_store.get_execution(execution_id)  # type: ignore[return-value]
