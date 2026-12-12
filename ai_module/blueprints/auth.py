"""ai_module/blueprints/auth.py — Local operator authentication, step-up reauth, logout and audit."""

from datetime import timedelta

from flask import Blueprint, current_app, g, jsonify, request

import dashboard
from dashboard_time import format_utc, parse_utc
from operator_auth import OPERATOR_AUTH_POLICY_VERSION, OperatorAuthError


auth_bp = Blueprint("auth", __name__)


def _set_session_cookie(response, auth_service, raw_token: str) -> None:
    response.set_cookie(
        auth_service.cookie_name,
        raw_token,
        max_age=auth_service.config["session_ttl_seconds"],
        httponly=True,
        samesite="Strict",
        secure=bool(request.is_secure),
        path="/",
    )


def _clear_session_cookie(response, auth_service) -> None:
    response.delete_cookie(
        auth_service.cookie_name,
        path="/",
        httponly=True,
        samesite="Strict",
    )


@auth_bp.get("/api/auth/status")
def auth_status():
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        return jsonify({
            "enabled": False,
            "policy_version": OPERATOR_AUTH_POLICY_VERSION,
            "authenticated": False,
            "operator": None,
            "step_up_supported": ["low", "medium"],
        })
    raw_token = request.cookies.get(auth.cookie_name)
    try:
        ctx = auth.verify_session(raw_token)
    except OperatorAuthError as exc:
        return jsonify({
            "enabled": True,
            "policy_version": OPERATOR_AUTH_POLICY_VERSION,
            "authenticated": False,
            "operator": None,
            "reason": exc.code,
            "step_up_supported": ["low", "medium"],
        })
    reauth_window = int(auth.config["reauth_window_seconds"])
    reauth_expires_at = None
    reauth_satisfied = False
    if ctx.reauth_at:
        reauth_dt = parse_utc(ctx.reauth_at, "reauth_at")
        reauth_expires_at = format_utc(reauth_dt + timedelta(seconds=reauth_window))
        reauth_satisfied = (auth._now() - reauth_dt) <= timedelta(seconds=reauth_window)
    return jsonify({
        "enabled": True,
        "policy_version": OPERATOR_AUTH_POLICY_VERSION,
        "authenticated": True,
        "operator": ctx.to_public_dict(include_csrf=False),
        "csrf_token": ctx.csrf_token,
        "reauth_window_seconds": reauth_window,
        "reauth_expires_at": reauth_expires_at,
        "reauth_satisfied": reauth_satisfied,
        "step_up_supported": ["low", "medium"],
    })


@auth_bp.post("/api/auth/login")
def auth_login():
    dashboard._validate_origin()
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError("auth_disabled", "Operator authentication đang tắt", 403)
    body = dashboard._json_body()
    unknown = set(body) - {"username", "password"}
    if unknown:
        raise ValueError("Payload đăng nhập chứa trường không hỗ trợ")
    raw_token, ctx = auth.authenticate(body.get("username"), body.get("password"))
    response = jsonify({
        "authenticated": True,
        "policy_version": OPERATOR_AUTH_POLICY_VERSION,
        "operator": ctx.to_public_dict(include_csrf=False),
        "csrf_token": ctx.csrf_token,
    })
    _set_session_cookie(response, auth, raw_token)
    return response, 200


@auth_bp.post("/api/auth/reauth")
def auth_reauth():
    dashboard._validate_origin()
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError("auth_disabled", "Operator authentication đang tắt", 403)
    raw_token = request.cookies.get(auth.cookie_name)
    ctx = getattr(g, "operator_session", None) or auth.verify_session(raw_token)
    auth.verify_csrf(ctx, request.headers.get("X-CSRF-Token"))
    body = dashboard._json_body()
    unknown = set(body) - {"password"}
    if unknown:
        raise ValueError("Payload step-up chỉ nhận password")
    new_token, new_ctx = auth.reauthenticate(raw_token, body.get("password"))
    response = jsonify({
        "authenticated": True,
        "reauthenticated": True,
        "operator": new_ctx.to_public_dict(include_csrf=False),
        "csrf_token": new_ctx.csrf_token,
    })
    _set_session_cookie(response, auth, new_token)
    return response, 200


@auth_bp.post("/api/auth/logout")
def auth_logout():
    dashboard._validate_origin()
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError("auth_disabled", "Operator authentication đang tắt", 403)
    raw_token = request.cookies.get(auth.cookie_name)
    ctx = getattr(g, "operator_session", None) or auth.verify_session(raw_token)
    auth.verify_csrf(ctx, request.headers.get("X-CSRF-Token"))
    body = dashboard._json_body()
    if body:
        raise ValueError("Logout không nhận trường dữ liệu bổ sung")
    result = auth.logout(raw_token)
    response = jsonify({"authenticated": False, **result})
    _clear_session_cookie(response, auth)
    return response, 200


@auth_bp.post("/api/auth/revoke-all")
def auth_revoke_all():
    dashboard._validate_origin()
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError("auth_disabled", "Operator authentication đang tắt", 403)
    raw_token = request.cookies.get(auth.cookie_name)
    ctx = getattr(g, "operator_session", None) or auth.verify_session(raw_token)
    auth.verify_csrf(ctx, request.headers.get("X-CSRF-Token"))
    body = dashboard._json_body()
    if set(body) - {"confirm"}:
        raise ValueError("Payload revoke-all chứa trường không hỗ trợ")
    if body.get("confirm") is not True:
        raise ValueError("confirm phải là true để thu hồi toàn bộ phiên")
    revoked_count = auth.revoke_operator_sessions(ctx.operator_id, reason="operator_revoke_all")
    response = jsonify({"authenticated": False, "revoked_sessions": revoked_count})
    _clear_session_cookie(response, auth)
    return response, 200


@auth_bp.get("/api/auth/audit")
def auth_audit():
    auth = current_app.config["OPERATOR_AUTH_SERVICE"]
    if not auth.enabled:
        raise OperatorAuthError("auth_disabled", "Operator authentication đang tắt", 403)
    ctx = getattr(g, "operator_session", None) or auth.verify_session(request.cookies.get(auth.cookie_name))
    auth.require_permission(ctx, "admin_settings")
    raw_limit = request.args.get("limit", "50")
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError) as exc:
        raise ValueError("limit phải là số nguyên") from exc
    return jsonify({"events": auth.list_audit_events(limit=limit)})
