"""Wazuh Active Response adapter for bounded temporary IP block & verified rollback (R4.2 / #22)."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
import subprocess
import time
from typing import Any, Callable

import requests

from reader import _tls_verify_value
from remediation_actions.registry import (
    DEFAULT_BLOCK_TTL_SECONDS,
    RemediationPolicyError,
    _validate_block_source_ip_params,
)
from remediation_planner import AssetInventory, ProtectedNetworkPolicy, TargetAsset
from remediation_worker import (
    CleanupResult,
    DispatchResult,
    ObserveResult,
    PreflightResult,
    VerifyResult,
)


_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EXECUTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_RULE_HANDLE_RE = re.compile(r"^wazuh-ai-rem:[A-Za-z0-9._:-]{1,96}$")
_REMOTE_SCRIPT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
_VALID_EXECUTION_MODES = frozenset({"fake_dry_run", "wazuh_active_response"})
_VALID_PROBE_MODES = frozenset({"none", "ssh_observe"})
_ALLOWED_REMEDIATION_KEYS = frozenset({
    "enabled",
    "execution_mode",
    "mode",
    "allowed_live_agent_ids",
    "inventory",
    "protected_ips",
    "protected_cidrs",
    "nat_shared_source_ips",
    "min_wazuh_version",
    "cleanup_poll_seconds",
    "execution_poll_seconds",
    "max_evidence_age_seconds",
    "backup_admin_path_verified",
    "endpoint_probe",
})
_ALLOWED_ENDPOINT_PROBE_KEYS = frozenset({
    "enabled",
    "mode",
    "ssh_host",
    "ssh_port",
    "ssh_user",
    "ssh_identity_path",
    "remote_script_path",
    "timeout_seconds",
    "traffic_probe_host",
    "traffic_probe_port",
    "traffic_probe_user",
    "traffic_probe_identity_path",
    "traffic_probe_target_port",
})


def _parse_semver(raw: str) -> tuple[int, ...]:
    cleaned = str(raw or "").strip().lstrip("vV")
    parts = []
    for seg in cleaned.split("."):
        digits = "".join(ch for ch in seg if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    if not parts:
        raise ValueError(f"Invalid version string: {raw!r}")
    return tuple(parts)


def _normalize_endpoint_probe_config(raw_probe: Any) -> dict[str, Any]:
    if raw_probe is None:
        raw_probe = {}
    if not isinstance(raw_probe, dict):
        raise ValueError("remediation.endpoint_probe phải là object")
    unknown = set(raw_probe) - _ALLOWED_ENDPOINT_PROBE_KEYS
    if unknown:
        raise ValueError(f"remediation.endpoint_probe chứa khóa không hỗ trợ: {sorted(unknown)}")

    probe_enabled = raw_probe.get("enabled", False)
    if not isinstance(probe_enabled, bool):
        raise ValueError("remediation.endpoint_probe.enabled phải là boolean")

    mode = str(raw_probe.get("mode", "none") or "none").strip()
    if mode not in _VALID_PROBE_MODES:
        raise ValueError(f"remediation.endpoint_probe.mode phải thuộc {sorted(_VALID_PROBE_MODES)}")

    def _port(key: str, default: int) -> int:
        val = raw_probe.get(key, default)
        if isinstance(val, bool) or not isinstance(val, int) or not 1 <= val <= 65535:
            raise ValueError(f"remediation.endpoint_probe.{key} phải là số nguyên 1..65535")
        return val

    timeout_s = raw_probe.get("timeout_seconds", 10)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or not 3 <= timeout_s <= 30:
        raise ValueError("remediation.endpoint_probe.timeout_seconds phải là số nguyên 3..30")

    remote_script = str(
        raw_probe.get(
            "remote_script_path",
            "/var/ossec/active-response/bin/wazuh-active-response-block-ip-temp",
        ) or ""
    ).strip()
    if ".." in remote_script or not _REMOTE_SCRIPT_PATH_RE.fullmatch(remote_script):
        raise ValueError("remediation.endpoint_probe.remote_script_path không hợp lệ")

    def _str_field(key: str) -> str:
        val = raw_probe.get(key, "")
        if val is None:
            return ""
        if not isinstance(val, str):
            raise ValueError(f"remediation.endpoint_probe.{key} phải là chuỗi")
        return val.strip()

    normalized = {
        "enabled": probe_enabled,
        "mode": mode,
        "ssh_host": _str_field("ssh_host"),
        "ssh_port": _port("ssh_port", 22),
        "ssh_user": _str_field("ssh_user"),
        "ssh_identity_path": _str_field("ssh_identity_path"),
        "remote_script_path": remote_script,
        "timeout_seconds": timeout_s,
        "traffic_probe_host": _str_field("traffic_probe_host"),
        "traffic_probe_port": _port("traffic_probe_port", 22),
        "traffic_probe_user": _str_field("traffic_probe_user"),
        "traffic_probe_identity_path": _str_field("traffic_probe_identity_path"),
        "traffic_probe_target_port": _port("traffic_probe_target_port", 22),
    }
    if probe_enabled:
        if mode != "ssh_observe":
            raise ValueError("remediation.endpoint_probe khi enabled=true phải đặt mode='ssh_observe'")
        if not normalized["ssh_user"] or not normalized["ssh_identity_path"]:
            raise ValueError("remediation.endpoint_probe khi enabled=true bắt buộc có ssh_user và ssh_identity_path")
    return normalized


def normalize_remediation_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize remediation configuration with fail-closed defaults."""
    root = cfg if isinstance(cfg, dict) else {}
    raw = root.get("remediation")
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("remediation config phải là object")

    unknown = set(raw) - _ALLOWED_REMEDIATION_KEYS
    if unknown:
        raise ValueError(f"remediation chứa khóa không hỗ trợ: {sorted(unknown)}")

    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("remediation.enabled phải là boolean")

    mode_val = raw.get("execution_mode", raw.get("mode", "fake_dry_run"))
    if not isinstance(mode_val, str) or mode_val not in _VALID_EXECUTION_MODES:
        raise ValueError(f"remediation.execution_mode phải thuộc {sorted(_VALID_EXECUTION_MODES)}")

    raw_allowed_agents = raw.get("allowed_live_agent_ids", [])
    if not isinstance(raw_allowed_agents, list):
        raise ValueError("remediation.allowed_live_agent_ids phải là list")
    allowed_agents: list[str] = []
    for aid in raw_allowed_agents:
        if not isinstance(aid, str) or aid.strip().lower() in {"", "all", "*"} or not _AGENT_ID_RE.fullmatch(aid):
            raise ValueError("remediation.allowed_live_agent_ids không cho phép 'all', '*' hoặc ID không hợp lệ")
        if aid in allowed_agents:
            raise ValueError("remediation.allowed_live_agent_ids không được trùng lặp")
        allowed_agents.append(aid)

    raw_nat = raw.get("nat_shared_source_ips", [])
    if not isinstance(raw_nat, list):
        raise ValueError("remediation.nat_shared_source_ips phải là list")
    nat_shared = [str(ipaddress.IPv4Address(ip)) for ip in raw_nat]

    min_version = str(raw.get("min_wazuh_version", "4.7.0") or "4.7.0").strip()
    _parse_semver(min_version)

    poll_s = raw.get("cleanup_poll_seconds", 15)
    if isinstance(poll_s, bool) or not isinstance(poll_s, int) or not 5 <= poll_s <= 300:
        raise ValueError("remediation.cleanup_poll_seconds phải là số nguyên 5..300")

    exec_poll_s = raw.get("execution_poll_seconds", 2)
    if isinstance(exec_poll_s, bool) or not isinstance(exec_poll_s, int) or not 1 <= exec_poll_s <= 60:
        raise ValueError("remediation.execution_poll_seconds phải là số nguyên 1..60")

    # #47: worker refuses dispatch when the plan's evidence is older than this
    # (measured from plan creation); bounded by the 600s maximum plan TTL.
    evidence_age_s = raw.get("max_evidence_age_seconds", 60)
    if (
        isinstance(evidence_age_s, bool)
        or not isinstance(evidence_age_s, int)
        or not 30 <= evidence_age_s <= 600
    ):
        raise ValueError("remediation.max_evidence_age_seconds phải là số nguyên 30..600")

    backup_admin = raw.get("backup_admin_path_verified", False)
    if not isinstance(backup_admin, bool):
        raise ValueError("remediation.backup_admin_path_verified phải là boolean")

    endpoint_probe_cfg = _normalize_endpoint_probe_config(raw.get("endpoint_probe"))

    if enabled and mode_val == "wazuh_active_response" and not allowed_agents:
        raise ValueError("wazuh_active_response bắt buộc khai báo ít nhất 1 agent cụ thể trong allowed_live_agent_ids")

    return {
        "enabled": enabled,
        "execution_mode": mode_val,
        "allowed_live_agent_ids": allowed_agents,
        "inventory": list(raw.get("inventory", [])) if isinstance(raw.get("inventory"), list) else [],
        "protected_ips": list(raw.get("protected_ips", [])) if isinstance(raw.get("protected_ips"), list) else [],
        "protected_cidrs": list(raw.get("protected_cidrs", [])) if isinstance(raw.get("protected_cidrs"), list) else [],
        "nat_shared_source_ips": nat_shared,
        "min_wazuh_version": min_version,
        "cleanup_poll_seconds": poll_s,
        "execution_poll_seconds": exec_poll_s,
        "max_evidence_age_seconds": evidence_age_s,
        "backup_admin_path_verified": backup_admin,
        "endpoint_probe": endpoint_probe_cfg,
    }


def _wazuh_failure_code(status_code: int, body: dict[str, Any]) -> str:
    """#65 L17: HTTP 200 kèm `error != 0` mang mã lỗi Wazuh trong failed_items (vd 1707 agent không active)."""
    if status_code >= 400:
        return f"wazuh_http_{status_code}"
    failed = ((body.get("data") or {}).get("failed_items") or []) if isinstance(body, dict) else []
    for item in failed:
        code = (item.get("error") or {}).get("code") if isinstance(item, dict) else None
        if isinstance(code, int) and not isinstance(code, bool):
            return f"wazuh_error_{code}"
    return f"wazuh_http_{status_code}"


class SshEndpointProbe:
    """Opt-in SSH probe calling packaged --observe on victim and optional TCP drop test from probe host."""

    def __init__(
        self,
        *,
        ssh_host: str = "",
        ssh_port: int = 22,
        ssh_user: str,
        ssh_identity_path: str,
        remote_script_path: str = "/var/ossec/active-response/bin/wazuh-active-response-block-ip-temp",
        timeout_seconds: int = 10,
        traffic_probe_host: str = "",
        traffic_probe_port: int = 22,
        traffic_probe_user: str = "",
        traffic_probe_identity_path: str = "",
        traffic_probe_target_port: int = 22,
        inventory: AssetInventory | None = None,
        runner: Callable[..., Any] | None = None,
        verify_attempts: int | None = None,
        sleep: Callable[[float], Any] | None = None,
    ):
        self.ssh_host = ssh_host.strip()
        self.ssh_port = int(ssh_port)
        self.ssh_user = ssh_user.strip()
        self.ssh_identity_path = ssh_identity_path.strip()
        self.remote_script_path = remote_script_path.strip()
        self.timeout_seconds = int(timeout_seconds)
        self.traffic_probe_host = traffic_probe_host.strip()
        self.traffic_probe_port = int(traffic_probe_port)
        self.traffic_probe_user = traffic_probe_user.strip()
        self.traffic_probe_identity_path = traffic_probe_identity_path.strip()
        self.traffic_probe_target_port = int(traffic_probe_target_port)
        self.inventory = inventory
        self._runner = runner or subprocess.run
        # Lab thật: thử lại tối đa 4 lần; runner giả trong test: 1 lần trừ khi chỉ định.
        self._verify_attempts = int(verify_attempts) if verify_attempts else (4 if runner is None else 1)
        self._sleep = sleep or time.sleep

    @classmethod
    def from_config(
        cls,
        probe_cfg: dict[str, Any],
        *,
        inventory: AssetInventory | None = None,
        runner: Callable[..., Any] | None = None,
    ) -> "SshEndpointProbe":
        return cls(
            ssh_host=str(probe_cfg.get("ssh_host") or ""),
            ssh_port=int(probe_cfg.get("ssh_port") or 22),
            ssh_user=str(probe_cfg.get("ssh_user") or ""),
            ssh_identity_path=str(probe_cfg.get("ssh_identity_path") or ""),
            remote_script_path=str(
                probe_cfg.get("remote_script_path")
                or "/var/ossec/active-response/bin/wazuh-active-response-block-ip-temp"
            ),
            timeout_seconds=int(probe_cfg.get("timeout_seconds") or 10),
            traffic_probe_host=str(probe_cfg.get("traffic_probe_host") or ""),
            traffic_probe_port=int(probe_cfg.get("traffic_probe_port") or 22),
            traffic_probe_user=str(probe_cfg.get("traffic_probe_user") or ""),
            traffic_probe_identity_path=str(probe_cfg.get("traffic_probe_identity_path") or ""),
            traffic_probe_target_port=int(probe_cfg.get("traffic_probe_target_port") or 22),
            inventory=inventory,
            runner=runner,
        )

    def _resolve_target_host(self, target_agent_id: str) -> str:
        if self.ssh_host:
            return self.ssh_host
        if self.inventory is not None:
            return self.inventory.resolve(target_agent_id).ip_address
        raise ValueError("endpoint_probe_target_host_missing")

    def _run_remote_observe(self, target_host: str, handle: str) -> dict[str, Any]:
        if not _RULE_HANDLE_RE.fullmatch(handle):
            return {"state": "unknown", "admin_reachable": False, "reason": "invalid_rule_handle"}
        cmd = [
            "ssh",
            "-i", self.ssh_identity_path,
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={self.timeout_seconds}",
            "-p", str(self.ssh_port),
            f"{self.ssh_user}@{target_host}",
            self.remote_script_path,
            "--observe",
            handle,
        ]
        try:
            proc = self._runner(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds + 2,
                check=False,
            )
        except Exception as exc:
            return {
                "state": "unknown",
                "admin_reachable": False,
                "reason": f"ssh_observe_error:{type(exc).__name__}",
            }
        if getattr(proc, "returncode", 1) != 0:
            return {
                "state": "unknown",
                "admin_reachable": False,
                "reason": f"ssh_observe_exit_{getattr(proc, 'returncode', 1)}",
            }
        try:
            parsed = json.loads((getattr(proc, "stdout", "") or "").strip() or "{}")
        except ValueError:
            return {"state": "unknown", "admin_reachable": True, "reason": "ssh_observe_invalid_json"}
        if not isinstance(parsed, dict):
            return {"state": "unknown", "admin_reachable": True, "reason": "ssh_observe_invalid_payload"}
        parsed.setdefault("admin_reachable", True)
        return parsed

    def _run_traffic_probe(self, target_host: str) -> tuple[bool, str]:
        if not (self.traffic_probe_host and self.traffic_probe_user and self.traffic_probe_identity_path):
            return False, "traffic_probe_unconfigured"
        ip_str = str(ipaddress.IPv4Address(target_host))
        probe_timeout = min(3, self.timeout_seconds)
        py_code = (
            "import socket,sys; s=socket.socket(); s.settimeout(float(sys.argv[3]));\n"
            "try:\n"
            " s.connect((sys.argv[1],int(sys.argv[2]))); s.close(); print('CONNECTED')\n"
            "except (socket.timeout,TimeoutError):\n"
            " print('DROP_TIMEOUT')\n"
            "except ConnectionRefusedError:\n"
            " print('CONN_REFUSED')\n"
            "except OSError as e:\n"
            " print('OS_ERR:'+type(e).__name__)"
        )
        cmd = [
            "ssh",
            "-i", self.traffic_probe_identity_path,
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={self.timeout_seconds}",
            "-p", str(self.traffic_probe_port),
            f"{self.traffic_probe_user}@{self.traffic_probe_host}",
            "python3",
            "-",
            ip_str,
            str(self.traffic_probe_target_port),
            str(probe_timeout),
        ]
        try:
            proc = self._runner(
                cmd,
                input=py_code,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds + 5,
                check=False,
            )
        except Exception as exc:
            return False, f"traffic_probe_error:{type(exc).__name__}"
        lines = [ln.strip() for ln in (getattr(proc, "stdout", "") or "").splitlines() if ln.strip()]
        if getattr(proc, "returncode", 1) == 0 and "DROP_TIMEOUT" in lines:
            return True, "traffic_dropped_timeout"
        if "CONNECTED" in lines:
            return False, "traffic_still_reachable"
        if "CONN_REFUSED" in lines:
            return False, "traffic_reached_host_rst"
        return False, f"traffic_probe_exit_{getattr(proc, 'returncode', 1)}"

    def __call__(
        self,
        *,
        action: str,
        execution_id: str,
        resource_handle: str,
        target_agent_id: str,
        source_ip: str,
    ) -> dict[str, Any]:
        try:
            target_host = self._resolve_target_host(target_agent_id)
        except Exception as exc:
            return {"state": "unknown", "admin_reachable": False, "reason": str(exc)[:120]}

        if action == "preflight":
            obs = self._run_remote_observe(target_host, "wazuh-ai-rem:preflight:000000000000")
            return {
                "admin_reachable": bool(obs.get("admin_reachable")),
                "state": str(obs.get("state") or "unknown"),
                "reason": str(obs.get("reason") or "ok"),
            }
        if action == "observe":
            return self._run_remote_observe(target_host, resource_handle)
        if action == "verify":
            attempts = self._verify_attempts
            obs = {}
            for attempt in range(attempts):
                obs = self._run_remote_observe(target_host, resource_handle)
                # #65 L15: script AR chèn rule iptables trước rồi mới ghi file state (owner); --observe
                # có thể thấy rule mà chưa thấy owner. Chỉ dừng khi đã có cả rule lẫn owner.
                settled = obs.get("state") == "applied" and bool(obs.get("owner_execution_id"))
                if settled or attempt + 1 >= attempts:
                    break
                self._sleep(1.0)
            admin_reachable = bool(obs.get("admin_reachable"))
            rule_present = obs.get("state") == "applied"
            owner_execution_id = str(obs.get("owner_execution_id") or "")
            if rule_present and admin_reachable:
                blocked_traffic, traffic_reason = self._run_traffic_probe(target_host)
            else:
                blocked_traffic = False
                traffic_reason = "rule_absent_or_admin_down"
            return {
                "rule_present": rule_present,
                "owner_execution_id": owner_execution_id,
                "blocked_traffic": blocked_traffic,
                "admin_reachable": admin_reachable,
                "traffic_probe_reason": traffic_reason,
            }
        return {"state": "unknown", "reason": "unsupported_probe_action"}


class WazuhBlockIpAdapter:
    """Executor adapter for single-agent Linux temporary IP block via Wazuh Manager API (:55000)."""

    adapter_version = "wazuh-active-response-block-ip-v1"
    execution_mode = "wazuh_active_response"
    simulated = False
    packaged_script_name = "wazuh-active-response-block-ip-temp"

    def __init__(
        self,
        wazuh_cfg: dict[str, Any],
        *,
        allowed_live_agent_ids: list[str] | tuple[str, ...],
        network_policy: ProtectedNetworkPolicy,
        inventory: AssetInventory | None = None,
        nat_shared_source_ips: list[str] | tuple[str, ...] = (),
        min_wazuh_version: str = "4.7.0",
        http_request: Callable[..., Any] | None = None,
        endpoint_probe: Callable[..., dict[str, Any]] | None = None,
    ):
        self.wazuh_cfg = dict(wazuh_cfg or {})
        self.allowed_live_agent_ids = frozenset(
            aid for aid in allowed_live_agent_ids
            if isinstance(aid, str) and aid.strip().lower() not in {"", "all", "*"}
        )
        self.network_policy = network_policy
        self.inventory = inventory
        self.nat_shared_source_ips = frozenset(str(ipaddress.IPv4Address(ip)) for ip in nat_shared_source_ips)
        self.min_wazuh_version = min_wazuh_version
        self._http_request = http_request or requests.request
        self.endpoint_probe = endpoint_probe

    def _base_url(self) -> str:
        proto = str(self.wazuh_cfg.get("protocol", "https") or "https")
        if proto not in {"http", "https"}:
            raise ValueError("wazuh.protocol must be http or https")
        host = str(self.wazuh_cfg.get("host") or "").strip()
        if not host:
            raise ValueError("wazuh.host is required")
        port = int(self.wazuh_cfg.get("port", 55000))
        return f"{proto}://{host}:{port}"

    def _verify_tls(self):
        return _tls_verify_value(self.wazuh_cfg, "wazuh")

    def _timeout(self) -> int:
        return int(self.wazuh_cfg.get("timeout", 30))

    @staticmethod
    def make_resource_handle(execution_id: str, target_agent_id: str, source_ip: str) -> str:
        if not _EXECUTION_ID_RE.fullmatch(str(execution_id or "")):
            raise ValueError("Invalid execution_id for resource handle")
        digest = hashlib.sha256(f"{execution_id}:{target_agent_id}:{source_ip}".encode("utf-8")).hexdigest()[:12]
        return f"wazuh-ai-rem:{execution_id}:{digest}"

    @staticmethod
    def manual_recovery_command(resource_handle: str, source_ip: str) -> str:
        """Provide exact ownership-scoped manual rollback command (never flushes firewall)."""
        return (
            "python3 -c "
            "\"import shlex,subprocess,sys; h=sys.argv[1]; "
            "lines=subprocess.check_output(['iptables','-S','INPUT'],text=True).splitlines(); "
            "tokens=[shlex.split(l) for l in lines if l.strip()]; "
            "[subprocess.run(['iptables','-D','INPUT',*t[2:]],check=True) "
            "for t in tokens if t[:2]==['-A','INPUT'] "
            "and any(t[i]=='--comment' and i+1<len(t) and t[i+1]==h for i in range(len(t)))]\" "
            f"'{resource_handle}' # removes only owned handle {resource_handle} for {source_ip}"
        )

    def _authenticate(self) -> str:
        user = str(self.wazuh_cfg.get("user") or "").strip()
        password = str(self.wazuh_cfg.get("password") or "")
        if not user or not password or password == "CHANGE_ME":
            raise PermissionError("wazuh_credentials_unconfigured")
        url = f"{self._base_url()}/security/user/authenticate"
        resp = self._http_request(
            "POST",
            url,
            auth=(user, password),
            verify=self._verify_tls(),
            timeout=self._timeout(),
        )
        resp.raise_for_status()
        body = resp.json()
        token = ((body or {}).get("data") or {}).get("token")
        if not isinstance(token, str) or not token:
            raise ValueError("wazuh_auth_missing_token")
        return token

    def _api_json(self, method: str, path: str, *, token: str, params: dict[str, Any] | None = None, json_body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        url = f"{self._base_url()}{path}"
        resp = self._http_request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}"},
            params=params,
            json=json_body,
            verify=self._verify_tls(),
            timeout=self._timeout(),
        )
        status = int(getattr(resp, "status_code", 200))
        try:
            body = resp.json()
        except ValueError:
            body = {}
        return status, body if isinstance(body, dict) else {}

    def _validate_policy_scope(self, target_agent_id: str, expected_target_ip: str, step: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        action_id = step.get("action_id")
        if action_id != "block_source_ip_temporary":
            return False, "action_not_allowed", {"action_id": action_id}
        if not isinstance(target_agent_id, str) or target_agent_id.strip().lower() in {"", "all", "*"}:
            return False, "agent_not_in_live_allowlist", {"target_agent_id": target_agent_id}
        if target_agent_id not in self.allowed_live_agent_ids:
            return False, "agent_not_in_live_allowlist", {"target_agent_id": target_agent_id}
        try:
            clean_params = _validate_block_source_ip_params(step.get("parameters"))
        except RemediationPolicyError as exc:
            return False, exc.code, {"error": str(exc)}

        source_ip = clean_params["source_ip"]
        if source_ip in self.nat_shared_source_ips:
            return False, "nat_shared_source_needs_review", {"source_ip": source_ip}

        try:
            if self.inventory is not None:
                asset = self.inventory.resolve(target_agent_id)
            else:
                asset = TargetAsset(
                    asset_id=f"live-{target_agent_id}",
                    agent_id=target_agent_id,
                    hostname=f"agent-{target_agent_id}",
                    ip_address=expected_target_ip,
                    os_family="linux",
                )
            self.network_policy.assert_blockable_source_ip(source_ip, asset)
        except RemediationPolicyError as exc:
            return False, exc.code, {"error": str(exc)}

        return True, "ok", clean_params

    def preflight(
        self,
        *,
        target_agent_id: str,
        expected_inventory_revision: str,
        expected_target_ip: str,
        step: dict[str, Any],
    ) -> PreflightResult:
        ok_scope, scope_code, scope_info = self._validate_policy_scope(target_agent_id, expected_target_ip, step)
        if not ok_scope:
            return PreflightResult(
                ok=False,
                agent_active=False,
                state_drift=True,
                reason=scope_code,
                details=scope_info,
            )

        token = self._authenticate()
        info_status, info_body = self._api_json("GET", "/", token=token)
        if info_status >= 400 or int(info_body.get("error", 0) or 0) != 0:
            return PreflightResult(
                ok=False,
                state_drift=True,
                reason="wazuh_manager_info_failed",
                details={"http_status": info_status},
            )
        api_version = str(((info_body.get("data") or {}).get("api_version")) or "")
        if not api_version or _parse_semver(api_version) < _parse_semver(self.min_wazuh_version):
            return PreflightResult(
                ok=False,
                state_drift=True,
                reason="wazuh_version_unsupported",
                details={"api_version": api_version, "min_version": self.min_wazuh_version},
            )

        ag_status, ag_body = self._api_json(
            "GET",
            "/agents",
            token=token,
            params={"agents_list": target_agent_id},
        )
        if ag_status >= 400 or int(ag_body.get("error", 0) or 0) != 0:
            return PreflightResult(
                ok=False,
                agent_active=False,
                state_drift=True,
                reason="wazuh_agent_lookup_failed",
                details={"http_status": ag_status},
            )
        items = ((ag_body.get("data") or {}).get("affected_items")) or []
        if len(items) != 1 or str(items[0].get("id") or "") != target_agent_id:
            return PreflightResult(
                ok=False,
                agent_active=False,
                state_drift=True,
                reason="agent_missing_from_wazuh",
            )
        agent = items[0]
        ag_state = str(agent.get("status") or "").lower()
        actual_ip = str(agent.get("ip") or "")
        os_info = agent.get("os") or {}
        os_text = " ".join(
            str(os_info.get(k) or "") for k in ("platform", "name", "uname")
        ).lower()
        is_linux = any(tok in os_text for tok in ("linux", "ubuntu", "debian", "centos", "rhel", "rocky", "alma"))
        if not is_linux:
            return PreflightResult(
                ok=False,
                agent_active=(ag_state == "active"),
                state_drift=True,
                actual_target_ip=actual_ip or None,
                reason="non_linux_agent_unsupported",
                details={"os": copy.deepcopy(os_info)},
            )
        if ag_state != "active":
            return PreflightResult(
                ok=False,
                agent_active=False,
                state_drift=True,
                actual_target_ip=actual_ip or None,
                reason="agent_not_active",
                details={"agent_status": ag_state},
            )
        if actual_ip != expected_target_ip:
            return PreflightResult(
                ok=False,
                agent_active=True,
                state_drift=True,
                actual_inventory_revision=expected_inventory_revision,
                actual_target_ip=actual_ip or None,
                reason="target_ip_drift",
                details={"expected_ip": expected_target_ip, "actual_ip": actual_ip},
            )

        probe_details: dict[str, Any] = {}
        if self.endpoint_probe is not None:
            probe = self.endpoint_probe(
                action="preflight",
                execution_id="",
                resource_handle="",
                target_agent_id=target_agent_id,
                source_ip=scope_info["source_ip"],
            )
            probe_details = copy.deepcopy(probe) if isinstance(probe, dict) else {}
            if probe_details.get("admin_reachable") is False:
                return PreflightResult(
                    ok=False,
                    agent_active=True,
                    state_drift=True,
                    actual_inventory_revision=expected_inventory_revision,
                    actual_target_ip=actual_ip,
                    reason="admin_path_unavailable",
                    details={"probe": probe_details},
                )

        return PreflightResult(
            ok=True,
            agent_active=True,
            state_drift=False,
            actual_inventory_revision=expected_inventory_revision,
            actual_target_ip=actual_ip,
            reason="ok",
            details={
                "api_version": api_version,
                "agent_status": ag_state,
                "probe": probe_details,
            },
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
        expected_ip = ""
        if self.inventory is not None:
            try:
                expected_ip = self.inventory.resolve(target_agent_id).ip_address
            except RemediationPolicyError as exc:
                return DispatchResult(
                    outcome="not_sent",
                    idempotency_key=idempotency_key,
                    error_code=exc.code,
                )
        ok_scope, scope_code, scope_info = self._validate_policy_scope(target_agent_id, expected_ip or "198.51.100.254", step)
        if not ok_scope:
            return DispatchResult(
                outcome="not_sent",
                idempotency_key=idempotency_key,
                error_code=scope_code,
                details=scope_info,
            )

        source_ip = scope_info["source_ip"]
        ttl_seconds = int(scope_info.get("ttl_seconds") or DEFAULT_BLOCK_TTL_SECONDS)
        handle = self.make_resource_handle(execution_id, target_agent_id, source_ip)

        try:
            token = self._authenticate()
        except (PermissionError, ValueError) as exc:
            return DispatchResult(
                outcome="not_sent",
                idempotency_key=idempotency_key,
                error_code=str(exc)[:64],
            )
        except requests.RequestException as exc:
            return DispatchResult(
                outcome="not_sent",
                idempotency_key=idempotency_key,
                error_code=f"auth_{type(exc).__name__}"[:64],
            )

        payload = {
            "command": f"!{self.packaged_script_name}",
            "arguments": [],
            "alert": {
                "data": {
                    "operation": "add",
                    "srcip": source_ip,
                    "source_ip": source_ip,
                    "execution_id": execution_id,
                    "rule_handle": handle,
                    "ttl_seconds": ttl_seconds,
                    "idempotency_key": idempotency_key,
                }
            },
        }
        try:
            status_code, body = self._api_json(
                "PUT",
                "/active-response",
                token=token,
                params={"agents_list": target_agent_id},
                json_body=payload,
            )
        except (requests.ConnectTimeout, ConnectionRefusedError) as exc:
            return DispatchResult(
                outcome="not_sent",
                idempotency_key=idempotency_key,
                error_code=f"connect_failed:{type(exc).__name__}"[:64],
            )
        except (requests.Timeout, TimeoutError, ConnectionResetError, BrokenPipeError, requests.ConnectionError) as exc:
            return DispatchResult(
                outcome="uncertain",
                resource_handle=handle,
                idempotency_key=idempotency_key,
                error_code=f"dispatch_uncertain:{type(exc).__name__}"[:64],
            )
        except Exception as exc:
            return DispatchResult(
                outcome="uncertain",
                resource_handle=handle,
                idempotency_key=idempotency_key,
                error_code=f"dispatch_error:{type(exc).__name__}"[:64],
            )

        if status_code >= 400 or int(body.get("error", 0) or 0) != 0:
            return DispatchResult(
                outcome="failed_definite",
                idempotency_key=idempotency_key,
                error_code=_wazuh_failure_code(status_code, body),
                details={"response": body},
            )
        affected = int(((body.get("data") or {}).get("total_affected_items")) or 0)
        if affected < 1:
            return DispatchResult(
                outcome="failed_definite",
                idempotency_key=idempotency_key,
                error_code="wazuh_no_agent_affected",
                details={"response": body},
            )

        # HTTP 200 from Wazuh Manager ONLY confirms dispatch acceptance, NEVER effect verification!
        return DispatchResult(
            outcome="accepted",
            resource_handle=handle,
            idempotency_key=idempotency_key,
            details={
                "execution_mode": self.execution_mode,
                "simulated": False,
                "adapter_version": self.adapter_version,
                "dispatch_id": dispatch_id,
                "target_agent_id": target_agent_id,
                "source_ip": source_ip,
                "ttl_seconds": ttl_seconds,
                "containment_only": True,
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
        if self.endpoint_probe is None:
            return VerifyResult(verified=False, reason="endpoint_probe_unconfigured")
        params = step.get("parameters") or {}
        source_ip = str(params.get("source_ip") or "")
        probe = self.endpoint_probe(
            action="verify",
            execution_id=execution_id,
            resource_handle=resource_handle,
            target_agent_id=target_agent_id,
            source_ip=source_ip,
        )
        if not isinstance(probe, dict):
            return VerifyResult(verified=False, reason="invalid_verify_probe_response")
        rule_present = probe.get("rule_present") is True
        owner_match = probe.get("owner_execution_id") == execution_id
        blocked_traffic = probe.get("blocked_traffic") is True
        admin_reachable = probe.get("admin_reachable") is True
        details = {
            "rule_present": rule_present,
            "owner_match": owner_match,
            "blocked_traffic": blocked_traffic,
            "admin_reachable": admin_reachable,
            "containment_only": True,
            "eradication_not_proven": True,
        }
        if not admin_reachable:
            return VerifyResult(verified=False, reason="admin_path_degraded", details=details)
        if not rule_present:
            return VerifyResult(verified=False, reason="rule_not_observed", details=details)
        if not owner_match:
            return VerifyResult(verified=False, reason="ownership_mismatch", details=details)
        if not blocked_traffic:
            return VerifyResult(verified=False, reason="traffic_not_blocked", details=details)
        return VerifyResult(verified=True, reason="effect_and_admin_path_verified", details=details)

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
        expected_handle = self.make_resource_handle(execution_id, target_agent_id, source_ip)
        if self.endpoint_probe is None:
            return ObserveResult(
                state="unknown",
                resource_handle=expected_handle,
                reason="endpoint_probe_unconfigured",
            )
        probe = self.endpoint_probe(
            action="observe",
            execution_id=execution_id,
            resource_handle=expected_handle,
            target_agent_id=target_agent_id,
            source_ip=source_ip,
        )
        if not isinstance(probe, dict):
            return ObserveResult(state="unknown", resource_handle=expected_handle, reason="invalid_probe_response")
        state = str(probe.get("state") or "unknown")
        owner = str(probe.get("owner_execution_id") or "")
        if state == "applied":
            if owner and owner != execution_id:
                # Never adopt a pre-existing or foreign firewall rule as ours
                return ObserveResult(
                    state="absent",
                    resource_handle=expected_handle,
                    reason="foreign_rule_preserved",
                    details={"foreign_owner": owner},
                )
            return ObserveResult(
                state="applied",
                resource_handle=expected_handle,
                owner_execution_id=execution_id,
                details=copy.deepcopy(probe),
            )
        if state == "absent":
            return ObserveResult(state="absent", resource_handle=expected_handle)
        return ObserveResult(
            state="unknown",
            resource_handle=expected_handle,
            reason=str(probe.get("reason") or "probe_inconclusive"),
            details=copy.deepcopy(probe),
        )

    def cleanup(
        self,
        *,
        execution_id: str,
        resource_handle: str,
        target_agent_id: str,
        source_ip: str,
    ) -> CleanupResult:
        manual_cmd = self.manual_recovery_command(resource_handle, source_ip)
        if not resource_handle.startswith(f"wazuh-ai-rem:{execution_id}:"):
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="ownership_mismatch_preserved_existing_rule",
                details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle},
            )
        if target_agent_id not in self.allowed_live_agent_ids:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="agent_not_in_live_allowlist",
                details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle},
            )

        if self.endpoint_probe is not None:
            pre_obs = self.endpoint_probe(
                action="observe",
                execution_id=execution_id,
                resource_handle=resource_handle,
                target_agent_id=target_agent_id,
                source_ip=source_ip,
            )
            if isinstance(pre_obs, dict):
                if pre_obs.get("state") == "applied" and pre_obs.get("owner_execution_id") not in ("", execution_id):
                    return CleanupResult(
                        ok=False,
                        removed_handle="",
                        reason="ownership_mismatch_preserved_existing_rule",
                        details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle},
                    )
                if pre_obs.get("state") == "absent":
                    return CleanupResult(ok=True, removed_handle=resource_handle, reason="already_absent")

        try:
            token = self._authenticate()
            status_code, body = self._api_json(
                "PUT",
                "/active-response",
                token=token,
                params={"agents_list": target_agent_id},
                json_body={
                    "command": f"!{self.packaged_script_name}",
                    "arguments": [],
                    "alert": {
                        "data": {
                            "operation": "delete",
                            "srcip": source_ip,
                            "source_ip": source_ip,
                            "execution_id": execution_id,
                            "rule_handle": resource_handle,
                        }
                    },
                },
            )
        except Exception as exc:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason=f"cleanup_error:{type(exc).__name__}"[:120],
                details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle},
            )

        if status_code >= 400 or int(body.get("error", 0) or 0) != 0:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason=_wazuh_failure_code(status_code, body),
                details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle, "response": body},
            )

        affected = int(((body.get("data") or {}).get("total_affected_items")) or 0)
        if affected < 1:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="wazuh_no_agent_affected",
                details={"manual_recovery_cmd": manual_cmd, "resource_handle": resource_handle, "response": body},
            )

        if self.endpoint_probe is None:
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="cleanup_verification_unconfigured",
                details={
                    "execution_mode": self.execution_mode,
                    "simulated": False,
                    "dispatched": True,
                    "verified": False,
                    "manual_recovery_cmd": manual_cmd,
                    "resource_handle": resource_handle,
                    "source_ip": source_ip,
                },
            )

        attempts = 4 if (isinstance(self.endpoint_probe, SshEndpointProbe) and self.endpoint_probe._runner is subprocess.run) else 1
        post_obs = None
        for attempt in range(attempts):
            post_obs = self.endpoint_probe(
                action="observe",
                execution_id=execution_id,
                resource_handle=resource_handle,
                target_agent_id=target_agent_id,
                source_ip=source_ip,
            )
            if isinstance(post_obs, dict) and post_obs.get("state") == "absent":
                break
            if attempt + 1 < attempts:
                time.sleep(1.0)
        if not isinstance(post_obs, dict) or post_obs.get("state") != "absent":
            return CleanupResult(
                ok=False,
                removed_handle="",
                reason="cleanup_verification_failed",
                details={
                    "manual_recovery_cmd": manual_cmd,
                    "resource_handle": resource_handle,
                    "probe": post_obs,
                },
            )

        return CleanupResult(
            ok=True,
            removed_handle=resource_handle,
            reason="owned_rule_removed_and_verified",
            details={"execution_mode": self.execution_mode, "simulated": False, "source_ip": source_ip},
        )
