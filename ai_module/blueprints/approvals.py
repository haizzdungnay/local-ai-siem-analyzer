"""ai_module/blueprints/approvals.py — Authenticated R2 remediation plan, approval & grant routes."""

from flask import Blueprint, current_app, g, jsonify, request

import dashboard
from operator_auth import OperatorAuthError
from remediation_store import ApprovalError


approvals_bp = Blueprint("approvals", __name__)


def _require_authenticated_context(permission: str):
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError(
            "auth_disabled",
            "Remediation approval endpoints bị khóa fail-closed khi operator_auth.enabled=false",
            403,
        )
    ctx = getattr(g, "operator_session", None) or auth.verify_session(request.cookies.get(auth.cookie_name))
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        auth.verify_csrf(ctx, request.headers.get("X-CSRF-Token"))
    auth.require_permission(ctx, permission, risk_level="low")
    return auth, ctx


def _remediation_enabled() -> bool:
    cfg = current_app.config["DASHBOARD_CFG"]
    rem = cfg.get("remediation")
    return isinstance(rem, dict) and rem.get("enabled") is True


def _require_remediation_enabled() -> None:
    if not _remediation_enabled():
        raise ApprovalError(
            "remediation_disabled",
            "remediation.enabled đang tắt (mặc định); từ chối confirm/dispatch",
            403,
        )


@approvals_bp.get("/api/remediation/status")
def remediation_status():
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    executions = approval_svc.rem_store.list_executions(limit=200)
    locks = approval_svc.rem_store.list_resource_locks()
    worker = current_app.config.get("REMEDIATION_WORKER")
    exec_mode = getattr(getattr(worker, "adapter", None), "execution_mode", "fake_dry_run") if worker else "fake_dry_run"
    return jsonify({
        "remediation_enabled": _remediation_enabled(),
        "mode": exec_mode,
        "runtime": approval_svc.rem_store.get_runtime_state(),
        "catalog": approval_svc.registry.unified_catalog(),
        "worker": {
            "mode": exec_mode,
            "active_locks": len(locks),
            "uncertain_count": sum(1 for ex in executions if ex.get("status") == "uncertain"),
            "pending_cleanup_count": sum(
                1 for ex in executions if ex.get("cleanup_required") and ex.get("cleanup_status") == "pending"
            ),
        },
    })


@approvals_bp.get("/api/remediation/plans")
def list_remediation_plans():
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    req_id = request.args.get("request_id") or None
    return jsonify({"plans": approval_svc.rem_store.list_plans(request_id=req_id)})


@approvals_bp.get("/api/remediation/plans/<plan_id>")
def get_remediation_plan(plan_id):
    _, ctx = _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    plan = approval_svc.build_plan_view(
        plan_id,
        ctx,
        remediation_enabled=_remediation_enabled(),
    )
    if not plan:
        return dashboard._error("Không tìm thấy remediation plan", 404)
    return jsonify({"plan": plan})


@approvals_bp.get("/api/remediation/executions")
def list_remediation_executions():
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    plan_id = request.args.get("plan_id") or None
    return jsonify({"executions": approval_svc.rem_store.list_executions(plan_id=plan_id)})


@approvals_bp.get("/api/remediation/executions/<execution_id>/journal")
def get_remediation_execution_journal(execution_id):
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    ex = approval_svc.rem_store.get_execution(execution_id)
    if ex is None:
        return dashboard._error("Không tìm thấy execution", 404)
    return jsonify({
        "execution": ex,
        "journal": approval_svc.rem_store.list_dispatch_journal(execution_id=execution_id),
        "resource_locks": [
            lk for lk in approval_svc.rem_store.list_resource_locks()
            if lk.get("execution_id") == execution_id
        ],
    })


@approvals_bp.post("/api/remediation/executions/<execution_id>/reconcile")
def reconcile_remediation_execution(execution_id):
    dashboard._validate_origin()
    auth, ctx = _require_authenticated_context("admin_settings")
    auth.require_permission(ctx, "admin_settings", risk_level="medium")
    body = dashboard._json_body()
    if set(body) - {"force"}:
        raise ValueError("Payload reconcile execution chứa trường không hỗ trợ")
    worker = current_app.config.get("REMEDIATION_WORKER")
    if worker is None:
        raise ApprovalError("worker_unavailable", "RemediationWorker chưa được cấu hình", 500)
    res = worker.reconcile_execution(execution_id, force_running_reconcile=bool(body.get("force", False)))
    return jsonify({"execution": res}), 200


@approvals_bp.post("/api/remediation/executions/<execution_id>/cleanup")
def cleanup_remediation_execution(execution_id):
    dashboard._validate_origin()
    _require_authenticated_context("revoke")
    body = dashboard._json_body()
    if body:
        raise ValueError("Payload cleanup không nhận trường bổ sung")
    worker = current_app.config.get("REMEDIATION_WORKER")
    if worker is None:
        raise ApprovalError("worker_unavailable", "RemediationWorker chưa được cấu hình", 500)
    res = worker.run_cleanup(execution_id)
    return jsonify({"execution": res}), 200


@approvals_bp.get("/api/remediation/grants")
def list_remediation_grants():
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    req_id = request.args.get("request_id") or None
    return jsonify({
        "access_requests": approval_svc.rem_store.list_tool_access_requests(request_id=req_id),
        "grants": approval_svc.rem_store.list_tool_grants(request_id=req_id),
    })


@approvals_bp.get("/api/remediation/events")
def list_remediation_events():
    _require_authenticated_context("read")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    req_id = request.args.get("request_id") or None
    return jsonify({"events": approval_svc.rem_store.list_events(request_id=req_id)})


@approvals_bp.post("/api/remediation/plans")
def submit_remediation_plan():
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("investigate")
    body = dashboard._json_body()
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    planner = approval_svc.planner
    if planner is None:
        raise ApprovalError("planner_unavailable", "RemediationPlanner chưa được cấu hình", 500)

    bundle = planner.build_plan(
        request_id=body.get("request_id"),
        target_agent_id=body.get("target_agent_id"),
        expected_inventory_revision=body.get("expected_inventory_revision"),
        proposed_steps=body.get("steps"),
        evidence_snapshot=body.get("evidence_snapshot"),
        receipts=body.get("receipts"),
        plan_version=body.get("plan_version", 1),
        plan_ttl_seconds=body.get("plan_ttl_seconds", 600),
        max_execution_seconds=body.get("max_execution_seconds", 900),
        model_confidence=body.get("model_confidence"),
    )
    created = approval_svc.submit_plan(bundle, ctx)
    return jsonify({"plan": created}), 201


@approvals_bp.post("/api/remediation/plans/<plan_id>/review")
def review_remediation_plan(plan_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("review")
    body = dashboard._json_body()
    if set(body) - {"note"}:
        raise ValueError("Payload review chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    res = approval_svc.review_plan(plan_id, ctx)
    return jsonify(res), 200


@approvals_bp.post("/api/remediation/plans/<plan_id>/confirm")
def confirm_remediation_plan(plan_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("confirm")
    _require_remediation_enabled()
    body = dashboard._json_body()
    if set(body) - {"expected_plan_sha256", "challenge_token", "channel_event_id"}:
        raise ValueError("Payload confirm chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    res = approval_svc.confirm_plan(
        plan_id=plan_id,
        expected_plan_sha256=body.get("expected_plan_sha256", ""),
        challenge_token=body.get("challenge_token", ""),
        session_ctx=ctx,
        channel="web_host",
        channel_event_id=body.get("channel_event_id"),
    )
    return jsonify(res), 200


@approvals_bp.post("/api/remediation/plans/<plan_id>/reject")
def reject_remediation_plan(plan_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("review")
    body = dashboard._json_body()
    if set(body) - {"reason"}:
        raise ValueError("Payload reject chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    return jsonify(approval_svc.reject_plan(plan_id, ctx, reason=body.get("reason", "operator_rejected"))), 200


@approvals_bp.post("/api/remediation/plans/<plan_id>/revoke")
def revoke_remediation_plan(plan_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("revoke")
    body = dashboard._json_body()
    if set(body) - {"reason"}:
        raise ValueError("Payload revoke chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    return jsonify(approval_svc.revoke_plan(plan_id, ctx, reason=body.get("reason", "operator_revoked"))), 200


@approvals_bp.post("/api/remediation/grants/request")
def request_remediation_tool_grant():
    dashboard._validate_origin()
    auth, ctx = _require_authenticated_context("request_tool")
    body = dashboard._json_body()
    if set(body) - {"request_id", "tool_id", "scope", "reason", "evidence_refs", "ttl_seconds", "idempotency_key"}:
        raise ValueError("Payload request tool access chứa trường không hỗ trợ")
    req_id = body.get("request_id")
    if not isinstance(req_id, str) or not req_id:
        raise ValueError("request_id không hợp lệ")
    binding = auth.create_mcp_binding(ctx, req_id)
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    out = approval_svc.request_tool_access(
        binding=binding,
        tool_id=body.get("tool_id", ""),
        scope=body.get("scope") or {},
        reason=body.get("reason", ""),
        evidence_refs=body.get("evidence_refs") or [],
        idempotency_key=body.get("idempotency_key"),
        ttl_seconds=body.get("ttl_seconds", 300),
    )
    return jsonify({"access_request": out}), 201


@approvals_bp.post("/api/remediation/grants/<access_request_id>/decide")
def decide_remediation_tool_grant(access_request_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("grant_tool")
    body = dashboard._json_body()
    if set(body) - {"decision", "max_uses", "ttl_seconds", "reason"}:
        raise ValueError("Payload grant decision chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    out = approval_svc.decide_tool_access(
        access_request_id=access_request_id,
        decision=body.get("decision", ""),
        session_ctx=ctx,
        max_uses=body.get("max_uses", 1),
        ttl_seconds=body.get("ttl_seconds", 300),
        reason=body.get("reason", ""),
    )
    return jsonify(out), 200


@approvals_bp.post("/api/remediation/grants/<grant_id>/revoke")
def revoke_remediation_tool_grant(grant_id):
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("revoke")
    body = dashboard._json_body()
    if set(body) - {"reason"}:
        raise ValueError("Payload revoke grant chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    return jsonify({"grant": approval_svc.revoke_tool_grant(grant_id, ctx, reason=body.get("reason", "operator_revoked"))}), 200


@approvals_bp.post("/api/remediation/kill-switch")
def toggle_remediation_kill_switch():
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("emergency_stop")
    body = dashboard._json_body()
    if set(body) - {"active", "reason"} or not isinstance(body.get("active"), bool):
        raise ValueError("kill-switch yêu cầu {active: bool, reason?: str}")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    if body["active"]:
        state = approval_svc.activate_kill_switch(ctx, reason=body.get("reason", "emergency_stop"))
    else:
        state = approval_svc.clear_kill_switch(ctx, reason=body.get("reason", "operator_cleared"))
    return jsonify({"runtime": state}), 200


@approvals_bp.post("/api/remediation/recovery/reconcile")
def reconcile_remediation_recovery():
    dashboard._validate_origin()
    _, ctx = _require_authenticated_context("admin_settings")
    body = dashboard._json_body()
    if set(body) - {"note"}:
        raise ValueError("Payload reconcile chứa trường không hỗ trợ")
    approval_svc = current_app.config["APPROVAL_SERVICE"]
    return jsonify({"runtime": approval_svc.reconcile_recovery(ctx, note=body.get("note", "reconciled"))}), 200
