"""Local operator identity, revocable sessions, CSRF, RBAC and step-up checks (R2.1 / #16)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from werkzeug.security import check_password_hash, generate_password_hash

from dashboard_time import format_utc, parse_utc


OPERATOR_AUTH_POLICY_VERSION = "operator-auth-v1"
VALID_ROLES = ("viewer", "analyst", "reviewer", "approver", "admin")
RISK_LEVELS = ("low", "medium", "high")

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "investigate", "request_tool"}),
    "reviewer": frozenset({"read", "investigate", "request_tool", "review", "grant_tool"}),
    "approver": frozenset({
        "read", "investigate", "request_tool", "review", "confirm", "execute",
        "grant_tool", "revoke", "emergency_stop", "admin_settings",
    }),
    "admin": frozenset({
        "read", "investigate", "request_tool", "review", "confirm", "execute",
        "grant_tool", "revoke", "emergency_stop", "admin_settings", "manage_operators",
    }),
}

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")
_OPERATOR_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_DEFAULT_OPERATOR_AUTH = {
    "enabled": False,
    "session_ttl_seconds": 3600,
    "reauth_window_seconds": 300,
    "max_failed_logins": 5,
    "lockout_seconds": 300,
    "cookie_name": "siem_operator_session",
    "bootstrap_operator": None,
}
_DUMMY_SCRYPT_HASH = generate_password_hash("dummy-timing-guard-placeholder-00", method="scrypt")


class OperatorAuthError(ValueError):
    """Typed authentication/authorization failure carrying HTTP status and safe error code."""

    def __init__(self, code: str, message: str, http_status: int = 403):
        self.code = str(code)
        self.http_status = int(http_status)
        super().__init__(str(message))


def _canonical_sha256(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _clean_reason(value: str) -> str:
    return _CONTROL_RE.sub(" ", str(value or "")).strip()[:120]


def _validate_int_range(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} phải là số nguyên trong khoảng {minimum}..{maximum}")
    return value


def _validate_password_hash(value: Any, *, field_name: str = "password_hash") -> str:
    if not isinstance(value, str) or not (value.startswith("scrypt:") or value.startswith("pbkdf2:")):
        raise ValueError(f"{field_name} phải dùng định dạng scrypt: hoặc pbkdf2:")
    if len(value) > 512:
        raise ValueError(f"{field_name} vượt quá độ dài cho phép")
    return value


def hash_operator_password(password: str) -> str:
    """Hash a host operator password with Werkzeug scrypt after length checks."""
    if not isinstance(password, str) or len(password) < 12 or len(password) > 256:
        raise ValueError("Mật khẩu operator phải dài 12..256 ký tự")
    return generate_password_hash(password, method="scrypt")


@dataclass(frozen=True)
class OperatorSessionContext:
    session_id: str
    operator_id: str
    username: str
    role: str
    role_version: int
    csrf_token: str
    expires_at: str
    reauth_at: str | None = None

    def to_public_dict(self, *, include_csrf: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "session_id": self.session_id,
            "operator_id": self.operator_id,
            "username": self.username,
            "role": self.role,
            "role_version": self.role_version,
            "expires_at": self.expires_at,
            "reauth_at": self.reauth_at,
            "permissions": sorted(ROLE_PERMISSIONS.get(self.role, frozenset())),
        }
        if include_csrf:
            payload["csrf_token"] = self.csrf_token
        return payload


@dataclass(frozen=True)
class McpCallerBinding:
    """Server-created immutable caller identity binding attached to MCP stdio/sessions."""

    operator_id: str
    role: str
    session_id: str
    role_version: int
    request_id: str
    issued_at: str
    expires_at: str
    binding_sha256: str

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "operator_id": self.operator_id,
            "role": self.role,
            "session_id": self.session_id,
            "role_version": self.role_version,
            "request_id": self.request_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def verify(self, *, now: datetime | None = None) -> None:
        if (
            not self.operator_id
            or not self.session_id
            or not self.request_id
            or self.role not in VALID_ROLES
            or isinstance(self.role_version, bool)
            or not isinstance(self.role_version, int)
            or self.role_version < 1
        ):
            raise OperatorAuthError("unauthenticated", "MCP caller binding không hợp lệ", 401)
        expected = _canonical_sha256(self.canonical_payload())
        if not hmac.compare_digest(expected, self.binding_sha256):
            raise OperatorAuthError("unauthenticated", "MCP caller binding digest không khớp", 401)
        now_dt = parse_utc(now) if now is not None else datetime.now(timezone.utc)
        if parse_utc(self.expires_at, "expires_at") <= now_dt:
            raise OperatorAuthError("session_expired", "MCP caller binding đã hết hạn", 401)


@dataclass(frozen=True)
class ServiceIdentity:
    """Dedicated background worker identity separate from browser operator sessions."""

    service_id: str
    kind: str = "worker"
    capabilities: tuple[str, ...] = ("execute_approved_plan", "reconcile_cleanup")

    def assert_capability(self, capability: str) -> None:
        if self.kind != "worker" or capability not in self.capabilities:
            raise OperatorAuthError("forbidden_role", f"Service identity thiếu quyền {capability}", 403)


def normalize_operator_auth_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Validate operator_auth config without storing or permitting plaintext passwords."""
    root = cfg if isinstance(cfg, dict) else {}
    raw = root.get("operator_auth")
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("operator_auth config phải là object")

    unknown = set(raw) - set(_DEFAULT_OPERATOR_AUTH)
    if unknown:
        raise ValueError(f"operator_auth chứa khóa không hỗ trợ: {sorted(unknown)}")

    merged = {**_DEFAULT_OPERATOR_AUTH, **raw}
    if not isinstance(merged["enabled"], bool):
        raise ValueError("operator_auth.enabled phải là boolean")
    merged["session_ttl_seconds"] = _validate_int_range(
        merged["session_ttl_seconds"], "operator_auth.session_ttl_seconds", 300, 86400,
    )
    merged["reauth_window_seconds"] = _validate_int_range(
        merged["reauth_window_seconds"], "operator_auth.reauth_window_seconds", 60, 1800,
    )
    merged["max_failed_logins"] = _validate_int_range(
        merged["max_failed_logins"], "operator_auth.max_failed_logins", 3, 20,
    )
    merged["lockout_seconds"] = _validate_int_range(
        merged["lockout_seconds"], "operator_auth.lockout_seconds", 60, 3600,
    )
    cookie_name = merged["cookie_name"]
    if not isinstance(cookie_name, str) or not _COOKIE_NAME_RE.fullmatch(cookie_name):
        raise ValueError("operator_auth.cookie_name không hợp lệ")

    remediation_cfg = root.get("remediation")
    if isinstance(remediation_cfg, dict) and remediation_cfg.get("enabled") is True and not merged["enabled"]:
        raise ValueError("remediation.enabled=true bắt buộc bật operator_auth.enabled=true")

    boot = merged["bootstrap_operator"]
    if boot is not None:
        if not isinstance(boot, dict):
            raise ValueError("operator_auth.bootstrap_operator phải là object hoặc null")
        if "password" in boot:
            raise ValueError("operator_auth.bootstrap_operator không được chứa plaintext password")
        allowed_boot = {"operator_id", "username", "role", "password_hash", "password_hash_env"}
        unknown_boot = set(boot) - allowed_boot
        if unknown_boot:
            raise ValueError(f"bootstrap_operator chứa khóa không hỗ trợ: {sorted(unknown_boot)}")

        operator_id = boot.get("operator_id", "op-admin-1")
        if not isinstance(operator_id, str) or not _OPERATOR_ID_RE.fullmatch(operator_id):
            raise ValueError("bootstrap_operator.operator_id không hợp lệ")
        username = boot.get("username", "soc-admin")
        if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
            raise ValueError("bootstrap_operator.username không hợp lệ")
        role = boot.get("role", "approver")
        if role not in VALID_ROLES:
            raise ValueError(f"bootstrap_operator.role phải thuộc {VALID_ROLES}")

        resolved_hash = None
        if "password_hash" in boot and boot["password_hash"] is not None:
            resolved_hash = _validate_password_hash(
                boot["password_hash"], field_name="bootstrap_operator.password_hash",
            )
        elif "password_hash_env" in boot and boot["password_hash_env"]:
            env_name = boot["password_hash_env"]
            if not isinstance(env_name, str) or not re.fullmatch(r"[A-Z0-9_]{3,64}", env_name):
                raise ValueError("bootstrap_operator.password_hash_env không hợp lệ")
            env_val = os.environ.get(env_name, "").strip()
            if env_val:
                resolved_hash = _validate_password_hash(env_val, field_name=env_name)

        merged["bootstrap_operator"] = {
            "operator_id": operator_id,
            "username": username,
            "role": role,
            "password_hash": resolved_hash,
            "password_hash_env": boot.get("password_hash_env"),
        }
    return merged


class OperatorAuthService:
    """Stateful local operator identity, session rotation, CSRF and RBAC manager."""

    def __init__(
        self,
        store: Any,
        cfg: dict[str, Any] | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self.store = store
        self.config = normalize_operator_auth_config(cfg)
        self.enabled: bool = self.config["enabled"]
        self.cookie_name: str = self.config["cookie_name"]
        self._clock = clock or (lambda: datetime.now(timezone.utc))

        boot = self.config.get("bootstrap_operator")
        if self.enabled and boot and boot.get("password_hash"):
            self.bootstrap_operator(
                operator_id=boot["operator_id"],
                username=boot["username"],
                password_hash=boot["password_hash"],
                role=boot["role"],
                exist_ok=True,
            )

    def _now(self, now: datetime | None = None) -> datetime:
        dt_val = now if now is not None else self._clock()
        return parse_utc(dt_val, "now")

    def _audit(
        self,
        connection: Any,
        event_type: str,
        *,
        operator_id: str = "",
        session_id: str = "",
        role: str = "",
        outcome: str,
        reason: str = "",
        now_dt: datetime,
    ) -> None:
        connection.execute(
            """INSERT INTO operator_auth_audit(
                   event_type, operator_id, session_id, role, outcome, reason, created_at
               ) VALUES(?,?,?,?,?,?,?)""",
            (
                event_type[:64],
                operator_id[:64],
                session_id[:64],
                role[:32],
                outcome[:32],
                _clean_reason(reason),
                format_utc(now_dt),
            ),
        )

    @staticmethod
    def _invalidate_linked_r2_tokens_in_tx(
        connection: Any,
        *,
        operator_id: str,
        session_id: str | None = None,
        reason: str,
        now_iso: str,
    ) -> None:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        cleaned_reason = _clean_reason(reason)
        if "approval_challenges" in tables:
            if session_id:
                connection.execute(
                    """UPDATE approval_challenges
                       SET status='revoked', invalidated_at=?, invalidation_reason=?
                       WHERE operator_id=? AND session_id=? AND status='active'""",
                    (now_iso, cleaned_reason, operator_id, session_id),
                )
            else:
                connection.execute(
                    """UPDATE approval_challenges
                       SET status='revoked', invalidated_at=?, invalidation_reason=?
                       WHERE operator_id=? AND status='active'""",
                    (now_iso, cleaned_reason, operator_id),
                )
        if "tool_grants" in tables and not session_id:
            connection.execute(
                """UPDATE tool_grants
                   SET status='revoked', revoked_at=?, revoke_reason=?
                   WHERE operator_id=? AND status='active'""",
                (now_iso, cleaned_reason, operator_id),
            )

    def bootstrap_operator(
        self,
        *,
        operator_id: str,
        username: str,
        password_hash: str,
        role: str,
        exist_ok: bool = True,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(operator_id, str) or not _OPERATOR_ID_RE.fullmatch(operator_id):
            raise ValueError("operator_id không hợp lệ")
        if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
            raise ValueError("username không hợp lệ")
        if role not in VALID_ROLES:
            raise ValueError(f"role phải thuộc {VALID_ROLES}")
        checked_hash = _validate_password_hash(password_hash)
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)

        with self.store.transaction() as connection:
            existing = connection.execute(
                "SELECT operator_id, username, role, role_version, disabled FROM operator_identities "
                "WHERE operator_id=? OR username=?",
                (operator_id, username),
            ).fetchone()
            if existing:
                if not exist_ok:
                    raise ValueError("Operator hoặc username đã tồn tại")
                return {
                    "operator_id": existing["operator_id"],
                    "username": existing["username"],
                    "role": existing["role"],
                    "role_version": existing["role_version"],
                    "disabled": bool(existing["disabled"]),
                    "created": False,
                }
            connection.execute(
                """INSERT INTO operator_identities(
                       operator_id, username, password_hash, role, role_version,
                       disabled, failed_login_count, locked_until, created_at, updated_at
                   ) VALUES(?,?,?,?,1,0,0,NULL,?,?)""",
                (operator_id, username, checked_hash, role, now_iso, now_iso),
            )
            self._audit(
                connection,
                "operator_bootstrapped",
                operator_id=operator_id,
                role=role,
                outcome="allowed",
                reason="host_bootstrap",
                now_dt=now_dt,
            )
        return {
            "operator_id": operator_id,
            "username": username,
            "role": role,
            "role_version": 1,
            "disabled": False,
            "created": True,
        }

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        now: datetime | None = None,
    ) -> tuple[str, OperatorSessionContext]:
        if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
            raise OperatorAuthError("invalid_credentials", "Thông tin đăng nhập không hợp lệ", 401)
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        ttl = timedelta(seconds=self.config["session_ttl_seconds"])
        max_failures = self.config["max_failed_logins"]
        lockout_td = timedelta(seconds=self.config["lockout_seconds"])

        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM operator_identities WHERE username=?",
                (username,),
            ).fetchone()
            if row is None:
                check_password_hash(_DUMMY_SCRYPT_HASH, password)
                self._audit(
                    connection,
                    "login_failed",
                    outcome="denied",
                    reason="unknown_operator",
                    now_dt=now_dt,
                )
                connection.commit()
                raise OperatorAuthError("invalid_credentials", "Sai tên đăng nhập hoặc mật khẩu", 401)

            if row["disabled"]:
                self._audit(
                    connection,
                    "login_failed",
                    operator_id=row["operator_id"],
                    role=row["role"],
                    outcome="denied",
                    reason="account_disabled",
                    now_dt=now_dt,
                )
                # The transaction rolls back on raise; persist the audit row first (#65 L18).
                connection.commit()
                raise OperatorAuthError("account_disabled", "Tài khoản operator đã bị vô hiệu hóa", 403)

            if row["locked_until"] and parse_utc(row["locked_until"], "locked_until") > now_dt:
                self._audit(
                    connection,
                    "login_failed",
                    operator_id=row["operator_id"],
                    role=row["role"],
                    outcome="denied",
                    reason="account_locked",
                    now_dt=now_dt,
                )
                # Attempts during lockout are brute-force evidence; commit before raising (#65 L18).
                connection.commit()
                raise OperatorAuthError("account_locked", "Tài khoản đang tạm khóa do sai mật khẩu nhiều lần", 429)

            if not check_password_hash(row["password_hash"], password):
                failures = int(row["failed_login_count"]) + 1
                locked_until = format_utc(now_dt + lockout_td) if failures >= max_failures else None
                connection.execute(
                    """UPDATE operator_identities
                       SET failed_login_count=?, locked_until=?, updated_at=?
                       WHERE operator_id=?""",
                    (failures, locked_until, now_iso, row["operator_id"]),
                )
                self._audit(
                    connection,
                    "login_failed",
                    operator_id=row["operator_id"],
                    role=row["role"],
                    outcome="denied",
                    reason="account_locked" if locked_until else "invalid_password",
                    now_dt=now_dt,
                )
                # Keep lockout counter persisted while raising error.
                connection.commit()
                raise OperatorAuthError("invalid_credentials", "Sai tên đăng nhập hoặc mật khẩu", 401)

            raw_token = secrets.token_urlsafe(32)
            session_id = secrets.token_hex(16)
            csrf_token = secrets.token_urlsafe(32)
            expires_at = format_utc(now_dt + ttl)

            connection.execute(
                """UPDATE operator_identities
                   SET failed_login_count=0, locked_until=NULL, updated_at=?
                   WHERE operator_id=?""",
                (now_iso, row["operator_id"]),
            )
            connection.execute(
                """INSERT INTO operator_sessions(
                       session_id, operator_id, token_sha256, csrf_token, role_version,
                       created_at, expires_at, reauth_at, revoked_at, revoke_reason
                   ) VALUES(?,?,?,?,?,?,?,NULL,NULL,'')""",
                (
                    session_id,
                    row["operator_id"],
                    _hash_token(raw_token),
                    csrf_token,
                    row["role_version"],
                    now_iso,
                    expires_at,
                ),
            )
            self._audit(
                connection,
                "login_succeeded",
                operator_id=row["operator_id"],
                session_id=session_id,
                role=row["role"],
                outcome="allowed",
                now_dt=now_dt,
            )

        return raw_token, OperatorSessionContext(
            session_id=session_id,
            operator_id=row["operator_id"],
            username=row["username"],
            role=row["role"],
            role_version=int(row["role_version"]),
            csrf_token=csrf_token,
            expires_at=expires_at,
            reauth_at=None,
        )

    def verify_session(self, raw_token: str | None, *, now: datetime | None = None) -> OperatorSessionContext:
        """Validate session token purely read-only (safe for GET requests)."""
        if not isinstance(raw_token, str) or not raw_token or len(raw_token) > 512:
            raise OperatorAuthError("unauthenticated", "Yêu cầu đăng nhập operator hợp lệ", 401)
        now_dt = self._now(now)
        token_digest = _hash_token(raw_token)

        with closing(self.store._connect()) as connection:
            row = connection.execute(
                """SELECT s.session_id, s.operator_id, s.csrf_token, s.role_version AS session_role_version,
                          s.expires_at, s.reauth_at, s.revoked_at,
                          o.username, o.role, o.role_version AS current_role_version, o.disabled
                   FROM operator_sessions s
                   JOIN operator_identities o ON o.operator_id = s.operator_id
                   WHERE s.token_sha256=?""",
                (token_digest,),
            ).fetchone()

        if row is None:
            raise OperatorAuthError("unauthenticated", "Session operator không tồn tại", 401)
        if row["disabled"]:
            raise OperatorAuthError("account_disabled", "Tài khoản operator đã bị vô hiệu hóa", 403)
        if int(row["session_role_version"]) != int(row["current_role_version"]):
            raise OperatorAuthError("role_changed", "Quyền operator đã thay đổi; cần đăng nhập lại", 401)
        if row["revoked_at"] is not None:
            raise OperatorAuthError("session_revoked", "Session operator đã bị thu hồi", 401)
        if parse_utc(row["expires_at"], "expires_at") <= now_dt:
            raise OperatorAuthError("session_expired", "Session operator đã hết hạn", 401)

        return OperatorSessionContext(
            session_id=row["session_id"],
            operator_id=row["operator_id"],
            username=row["username"],
            role=row["role"],
            role_version=int(row["current_role_version"]),
            csrf_token=row["csrf_token"],
            expires_at=row["expires_at"],
            reauth_at=row["reauth_at"],
        )

    @staticmethod
    def verify_csrf(session_ctx: OperatorSessionContext, csrf_token: str | None) -> None:
        if not isinstance(csrf_token, str) or not csrf_token:
            raise OperatorAuthError("csrf_invalid", "Thiếu X-CSRF-Token hợp lệ", 403)
        if not hmac.compare_digest(session_ctx.csrf_token, csrf_token):
            raise OperatorAuthError("csrf_invalid", "X-CSRF-Token không hợp lệ", 403)

    def require_permission(
        self,
        session_ctx: OperatorSessionContext,
        permission: str,
        *,
        risk_level: str = "low",
        now: datetime | None = None,
    ) -> None:
        if risk_level not in RISK_LEVELS:
            raise OperatorAuthError("forbidden_role", f"Risk level không hợp lệ: {risk_level}", 403)
        if session_ctx.role not in VALID_ROLES or permission not in ROLE_PERMISSIONS[session_ctx.role]:
            raise OperatorAuthError(
                "forbidden_role",
                f"Role {session_ctx.role} không có quyền {permission}",
                403,
            )
        if risk_level == "high":
            raise OperatorAuthError(
                "step_up_unsupported",
                "Action rủi ro cao chưa được bật step-up MFA trong phạm vi MVP",
                403,
            )
        if risk_level == "medium":
            if not session_ctx.reauth_at:
                raise OperatorAuthError(
                    "step_up_required",
                    "Thao tác cần xác thực lại mật khẩu (step-up reauth)",
                    403,
                )
            now_dt = self._now(now)
            reauth_dt = parse_utc(session_ctx.reauth_at, "reauth_at")
            if now_dt - reauth_dt > timedelta(seconds=self.config["reauth_window_seconds"]):
                raise OperatorAuthError(
                    "step_up_required",
                    "Phiên step-up đã hết hạn; vui lòng xác thực lại mật khẩu",
                    403,
                )

    def reauthenticate(
        self,
        raw_token: str,
        password: str,
        *,
        now: datetime | None = None,
    ) -> tuple[str, OperatorSessionContext]:
        """Verify password for active session and rotate session ID/token/CSRF."""
        current = self.verify_session(raw_token, now=now)
        if not isinstance(password, str) or not password:
            raise OperatorAuthError("invalid_credentials", "Mật khẩu xác thực lại không hợp lệ", 401)
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        ttl = timedelta(seconds=self.config["session_ttl_seconds"])

        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT operator_id, username, password_hash, role, role_version, disabled "
                "FROM operator_identities WHERE operator_id=?",
                (current.operator_id,),
            ).fetchone()
            if row is None or row["disabled"] or int(row["role_version"]) != current.role_version:
                raise OperatorAuthError("role_changed", "Operator không còn hợp lệ", 401)
            if not check_password_hash(row["password_hash"], password):
                self._audit(
                    connection,
                    "reauth_failed",
                    operator_id=current.operator_id,
                    session_id=current.session_id,
                    role=current.role,
                    outcome="denied",
                    reason="invalid_password",
                    now_dt=now_dt,
                )
                connection.commit()
                raise OperatorAuthError("invalid_credentials", "Sai mật khẩu khi step-up reauth", 401)

            connection.execute(
                """UPDATE operator_sessions
                   SET revoked_at=?, revoke_reason='rotated_reauth'
                   WHERE session_id=? AND revoked_at IS NULL""",
                (now_iso, current.session_id),
            )
            new_raw_token = secrets.token_urlsafe(32)
            new_session_id = secrets.token_hex(16)
            new_csrf = secrets.token_urlsafe(32)
            expires_at = format_utc(now_dt + ttl)
            connection.execute(
                """INSERT INTO operator_sessions(
                       session_id, operator_id, token_sha256, csrf_token, role_version,
                       created_at, expires_at, reauth_at, revoked_at, revoke_reason
                   ) VALUES(?,?,?,?,?,?,?,?,NULL,'')""",
                (
                    new_session_id,
                    row["operator_id"],
                    _hash_token(new_raw_token),
                    new_csrf,
                    row["role_version"],
                    now_iso,
                    expires_at,
                    now_iso,
                ),
            )
            # Carry forward any active R2 challenges owned by the rotated session
            # so a subsequent single-session logout also revokes those challenges.
            tables = {
                t_row[0]
                for t_row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "approval_challenges" in tables:
                connection.execute(
                    """UPDATE approval_challenges
                       SET session_id=?
                       WHERE operator_id=? AND session_id=? AND status='active'""",
                    (new_session_id, row["operator_id"], current.session_id),
                )
            self._audit(
                connection,
                "reauth_succeeded",
                operator_id=row["operator_id"],
                session_id=new_session_id,
                role=row["role"],
                outcome="allowed",
                reason="session_rotated",
                now_dt=now_dt,
            )

        return new_raw_token, OperatorSessionContext(
            session_id=new_session_id,
            operator_id=row["operator_id"],
            username=row["username"],
            role=row["role"],
            role_version=int(row["role_version"]),
            csrf_token=new_csrf,
            expires_at=expires_at,
            reauth_at=now_iso,
        )

    def logout(self, raw_token: str, *, now: datetime | None = None) -> dict[str, Any]:
        ctx = self.verify_session(raw_token, now=now)
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        with self.store.transaction() as connection:
            connection.execute(
                """UPDATE operator_sessions
                   SET revoked_at=?, revoke_reason='logout'
                   WHERE session_id=? AND revoked_at IS NULL""",
                (now_iso, ctx.session_id),
            )
            self._invalidate_linked_r2_tokens_in_tx(
                connection,
                operator_id=ctx.operator_id,
                session_id=ctx.session_id,
                reason="logout",
                now_iso=now_iso,
            )
            self._audit(
                connection,
                "logout",
                operator_id=ctx.operator_id,
                session_id=ctx.session_id,
                role=ctx.role,
                outcome="allowed",
                reason="logout",
                now_dt=now_dt,
            )
        return {"revoked": True, "session_id": ctx.session_id}

    def revoke_operator_sessions(
        self,
        operator_id: str,
        *,
        reason: str = "manual_revoke",
        now: datetime | None = None,
    ) -> int:
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        cleaned_reason = _clean_reason(reason) or "manual_revoke"
        with self.store.transaction() as connection:
            changed = connection.execute(
                """UPDATE operator_sessions
                   SET revoked_at=?, revoke_reason=?
                   WHERE operator_id=? AND revoked_at IS NULL""",
                (now_iso, cleaned_reason, operator_id),
            ).rowcount
            self._invalidate_linked_r2_tokens_in_tx(
                connection,
                operator_id=operator_id,
                reason=cleaned_reason,
                now_iso=now_iso,
            )
            self._audit(
                connection,
                "sessions_revoked",
                operator_id=operator_id,
                outcome="allowed",
                reason=cleaned_reason,
                now_dt=now_dt,
            )
        return int(changed)

    def update_operator_role(
        self,
        operator_id: str,
        new_role: str,
        *,
        actor_id: str = "host_cli",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Update role, bump role_version, and revoke all active sessions/challenges/grants."""
        if new_role not in VALID_ROLES:
            raise ValueError(f"role phải thuộc {VALID_ROLES}")
        now_dt = self._now(now)
        now_iso = format_utc(now_dt)
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT operator_id, role, role_version FROM operator_identities WHERE operator_id=?",
                (operator_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Không tìm thấy operator {operator_id}")
            next_version = int(row["role_version"]) + 1
            connection.execute(
                """UPDATE operator_identities
                   SET role=?, role_version=?, updated_at=?
                   WHERE operator_id=?""",
                (new_role, next_version, now_iso, operator_id),
            )
            connection.execute(
                """UPDATE operator_sessions
                   SET revoked_at=COALESCE(revoked_at, ?),
                       revoke_reason=CASE WHEN revoke_reason='' THEN 'role_changed' ELSE revoke_reason END
                   WHERE operator_id=? AND revoked_at IS NULL""",
                (now_iso, operator_id),
            )
            self._invalidate_linked_r2_tokens_in_tx(
                connection,
                operator_id=operator_id,
                reason="role_changed",
                now_iso=now_iso,
            )
            self._audit(
                connection,
                "role_updated",
                operator_id=operator_id,
                role=new_role,
                outcome="allowed",
                reason=f"by:{_clean_reason(actor_id)}:{row['role']}->{new_role}",
                now_dt=now_dt,
            )
        return {
            "operator_id": operator_id,
            "previous_role": row["role"],
            "role": new_role,
            "role_version": next_version,
        }

    def get_operator_state(self, operator_id: str) -> dict[str, Any] | None:
        with closing(self.store._connect()) as connection:
            row = connection.execute(
                "SELECT operator_id, username, role, role_version, disabled, created_at, updated_at "
                "FROM operator_identities WHERE operator_id=?",
                (operator_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "operator_id": row["operator_id"],
            "username": row["username"],
            "role": row["role"],
            "role_version": int(row["role_version"]),
            "disabled": bool(row["disabled"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_mcp_binding(
        self,
        session_ctx: OperatorSessionContext,
        request_id: str,
        *,
        ttl_seconds: int = 600,
        now: datetime | None = None,
    ) -> McpCallerBinding:
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            raise ValueError("request_id không hợp lệ")
        ttl_checked = _validate_int_range(ttl_seconds, "ttl_seconds", 30, 3600)
        now_dt = self._now(now)
        issued_at = format_utc(now_dt)
        session_exp = parse_utc(session_ctx.expires_at, "session.expires_at")
        target_exp = min(now_dt + timedelta(seconds=ttl_checked), session_exp)
        expires_at = format_utc(target_exp)
        payload = {
            "operator_id": session_ctx.operator_id,
            "role": session_ctx.role,
            "session_id": session_ctx.session_id,
            "role_version": session_ctx.role_version,
            "request_id": request_id,
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
        return McpCallerBinding(
            operator_id=session_ctx.operator_id,
            role=session_ctx.role,
            session_id=session_ctx.session_id,
            role_version=session_ctx.role_version,
            request_id=request_id,
            issued_at=issued_at,
            expires_at=expires_at,
            binding_sha256=_canonical_sha256(payload),
        )

    @staticmethod
    def create_worker_identity(worker_name: str = "remediation_worker") -> ServiceIdentity:
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(worker_name or "remediation_worker"))[:64]
        return ServiceIdentity(service_id=f"svc:{cleaned}")

    def list_audit_events(self, limit: int = 50) -> list[dict[str, Any]]:
        checked_limit = _validate_int_range(limit, "limit", 1, 200)
        with closing(self.store._connect()) as connection:
            rows = connection.execute(
                """SELECT id, event_type, operator_id, session_id, role, outcome, reason, created_at
                   FROM operator_auth_audit ORDER BY id DESC LIMIT ?""",
                (checked_limit,),
            ).fetchall()
        return [dict(row) for row in rows]
