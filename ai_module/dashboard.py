"""Localhost-only Flask dashboard for Wazuh alert AI analysis."""

import atexit
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import Flask, current_app, g, jsonify, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

from analysis_service import ANALYSIS_VERSION, AnalysisService, aggregate_alerts, aggregate_rule_buckets
from dashboard_store import DashboardStore
from dashboard_time import format_utc, utc_now
from dashboard_worker import DashboardRuntime, PRESET_SECONDS
from gmail_notifier import GMAIL_CHANNEL, GmailConfigurationError, GmailDeliveryError
from llm import evaluation_only_window_model, normalize_llm_parameters
from operator_auth import (
    OperatorAuthError,
    OperatorAuthService,
    normalize_operator_auth_config,
)
from reader import (
    MODULE_DIR,
    IndexerSearchError,
    fetch_active_source_ips,
    fetch_alert_document,
    fetch_alerts_window,
    load_config,
    validate_time_range,
)
from security_test_runner import (
    SecurityTestBusyError,
    SecurityTestConfigurationError,
    SecurityTestRunner,
)
from telegram_notifier import TELEGRAM_CHANNEL, TelegramConfigurationError, TelegramDeliveryError

# Re-export report and DTO formatting for 100% backward compatibility
from dashboard_reports import (
    _agent_reference,
    _alert_detail_dto,
    _analysis_sha256,
    _apply_export_policy,
    _export_metadata,
    _is_sensitive_export_key,
    _job_report,
    _job_report_v1,
    _job_report_v2,
    _language_compliance,
    _masked_ip,
    _safe_detail_list,
    _safe_detail_text,
    _safe_export_value,
    _source_value,
)

if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

if __name__ == "__main__":
    sys.modules["dashboard"] = sys.modules[__name__]

from blueprints import (
    approvals_bp,
    auth_bp,
    ip_analysis_bp,
    jobs_bp,
    maintenance_bp,
    notifications_bp,
    security_tests_bp,
    ui_bp,
)
from remediation_actions import (
    ActionRegistry,
    RemediationPolicyError,
    SshEndpointProbe,
    WazuhBlockIpAdapter,
    normalize_remediation_config,
)
from remediation_planner import AssetInventory, ProtectedNetworkPolicy, RemediationPlanner, TargetAsset
from remediation_store import ApprovalError, RemediationStore
from remediation_worker import RemediationWorker, StatefulFakeAdapter
from approval_service import ApprovalService


WEB_DIR = MODULE_DIR / "web"
DEFAULT_CONFIG = MODULE_DIR / "config.yaml"
SECURITY_TEST_MODEL = "qwen2.5:7b"
# The local dashboard has no sensor or hardware workflows. Keep browser access
# to those capabilities denied unless an operator explicitly changes the policy.
DEFAULT_PERMISSIONS_POLICY = (
    "accelerometer=(), bluetooth=(), camera=(), display-capture=(), "
    "geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), "
    "payment=(), screen-wake-lock=(), serial=(), usb=()"
)
DEFAULT_DASHBOARD = {
    "host": "127.0.0.1",
    "port": 8765,
    "database_path": "dashboard_data/dashboard.db",
    "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
    "max_alerts_per_job": 2000,
    "max_aggregate_rule_buckets": 1000,
    "max_timeline_buckets": 96,
    "default_language": "vi",
    "max_pending_jobs": 100,
    "max_job_history": 200,
    "ingest_delay_seconds": 120,
    "max_catchup_windows": 24,
    "worker_poll_seconds": 1,
    "request_timeout_seconds": 30,
    "max_json_request_bytes": 65536,
    # Forwarded headers are attacker-controlled unless a known local proxy is
    # the only process able to reach this loopback listener.
    "trust_proxy_headers": False,
    "cors_allowed_origins": [],
    "security_headers": {
        "permissions_policy": DEFAULT_PERMISSIONS_POLICY,
        "hsts": None,
    },
    "retention_days": 0,
    "retention_keep_latest": 20,
    # Opt in only after operators update clients to perform a preview first.
    "require_preview_token": False,
    # SOC correlation normally needs the source address. Privacy owners can
    # select "mask" without changing the report schema.
    "export_ip_policy": "preserve",
    # Analyst notes are bounded and remain owner-controlled text. Set false
    # when notes must stay local to the dashboard.
    "export_review_notes": True,
    # Downloads are not stored by this service; this is advisory metadata only.
    "export_retention_days": None,
}


def _resolve_attack_chain(body):
    """Validate the optional attack-chain follow-up flag and its own window."""
    enabled = body.get("attack_chain", False)
    if not isinstance(enabled, bool):
        raise ValueError("attack_chain phai la boolean")
    seconds = body.get("attack_chain_seconds", 0)
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        raise ValueError("attack_chain_seconds phai la so nguyen")
    if not enabled:
        return False, 0
    if seconds and seconds not in PRESET_SECONDS:
        raise ValueError("attack_chain_seconds khong hop le")
    return True, seconds


def _error(message, status):
    return jsonify({"error": str(message)}), status


def _json_body():
    if not request.is_json:
        raise ValueError("Content-Type phải là application/json")
    max_bytes = current_app.config["MAX_JSON_BODY_BYTES"]
    if request.content_length is not None and request.content_length > max_bytes:
        raise RequestEntityTooLarge("JSON request body exceeds the configured limit")
    raw_body = request.get_data(cache=True)
    if len(raw_body) > max_bytes:
        raise RequestEntityTooLarge("JSON request body exceeds the configured limit")
    try:
        body = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("Invalid JSON body") from exc
    if not isinstance(body, dict):
        raise ValueError("JSON body phải là object")
    return body


def _resolve_llm_parameters(body, cfg, *, current=None):
    """Build an immutable job/schedule snapshot without exposing saved prompt text."""
    configured = cfg.get("ollama", {}).get("analysis", {})
    defaults = normalize_llm_parameters(configured)
    supplied = body.get("llm_parameters")
    if supplied is None:
        return dict(current) if current is not None else defaults
    if not isinstance(supplied, dict):
        raise ValueError("llm_parameters phải là object")
    merged = dict(current) if current is not None else defaults
    merged.update(supplied)
    return normalize_llm_parameters(merged)


def _llm_parameter_error(exc):
    """Return a client-safe, consistent response for bounded LLM controls."""
    return _error(f"Invalid LLM parameters: {exc}", 400)


def _normalize_origin(value):
    """Return a canonical browser origin and reject paths or credentials."""
    if not isinstance(value, str):
        raise ValueError("Origin khong hop le")
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Origin khong hop le") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Origin khong hop le")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if parsed.scheme == "https" else 80
    suffix = "" if port in {None, default_port} else f":{port}"
    return f"{parsed.scheme}://{host}{suffix}"


def _cors_allowed_origins(dashboard_cfg):
    values = dashboard_cfg.get("cors_allowed_origins", [])
    if not isinstance(values, list) or len(values) > 20:
        raise ValueError("dashboard.cors_allowed_origins phai la list toi da 20 origin")
    normalized = [_normalize_origin(value) for value in values]
    if len(set(normalized)) != len(normalized):
        raise ValueError("dashboard.cors_allowed_origins khong duoc trung lap")
    return normalized


def _optional_header_value(value, name):
    """Accept operator-owned literal header values, never multiline input."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"dashboard.security_headers.{name} must be a non-empty string or null")
    if len(value) > 2048 or "\r" in value or "\n" in value:
        raise ValueError(f"dashboard.security_headers.{name} must be a single safe header value")
    return value.strip()


def _security_headers_cfg(dashboard_cfg):
    configured = dashboard_cfg.get("security_headers", {})
    if configured is None:
        configured = {}
    if not isinstance(configured, dict):
        raise ValueError("dashboard.security_headers must be an object")
    unknown = set(configured) - {"permissions_policy", "hsts"}
    if unknown:
        raise ValueError("dashboard.security_headers contains unsupported keys")
    return {
        "permissions_policy": _optional_header_value(
            configured.get("permissions_policy", DEFAULT_PERMISSIONS_POLICY), "permissions_policy",
        ),
        "hsts": _optional_header_value(configured.get("hsts"), "hsts"),
    }


def _request_origin():
    return _normalize_origin(request.host_url.rstrip("/"))


def _validate_origin():
    origin = request.headers.get("Origin")
    if not origin:
        return
    try:
        normalized = _normalize_origin(origin)
    except ValueError as exc:
        raise ValueError("Cross-origin request bi tu choi") from exc
    allowed = current_app.config["CORS_ALLOWED_ORIGINS"]
    request_origin = _request_origin()
    forwarded = request.headers.get("X-Forwarded-Host") or request.headers.get("X-Forwarded-Proto")
    if forwarded and normalized == request_origin and normalized not in allowed:
        raise ValueError("Cross-origin request bị từ chối")
    if normalized != request_origin and normalized not in allowed:
        raise ValueError("Cross-origin request bị từ chối")


def _dashboard_cfg(cfg):
    configured = cfg.get("dashboard", {})
    if not isinstance(configured, dict):
        raise ValueError("dashboard config phải là object")
    dashboard = {**DEFAULT_DASHBOARD, **configured}
    if dashboard["host"] not in {"127.0.0.1", "localhost"}:
        raise ValueError("Dashboard MVP chỉ được bind 127.0.0.1")
    history_limit = dashboard["max_job_history"]
    if isinstance(history_limit, bool) or not isinstance(history_limit, int) or not 1 <= history_limit <= 200:
        raise ValueError("dashboard.max_job_history phải nằm trong khoảng 1..200")
    alert_limit = dashboard["max_alerts_per_job"]
    if isinstance(alert_limit, bool) or not isinstance(alert_limit, int) or not 1 <= alert_limit <= 9999:
        raise ValueError("dashboard.max_alerts_per_job phải nằm trong khoảng 1..9999")
    rule_buckets = dashboard["max_aggregate_rule_buckets"]
    if isinstance(rule_buckets, bool) or not isinstance(rule_buckets, int) or not 1 <= rule_buckets <= 5000:
        raise ValueError("dashboard.max_aggregate_rule_buckets phải nằm trong khoảng 1..5000")
    timeline_buckets = dashboard["max_timeline_buckets"]
    if isinstance(timeline_buckets, bool) or not isinstance(timeline_buckets, int) or not 12 <= timeline_buckets <= 288:
        raise ValueError("dashboard.max_timeline_buckets phải nằm trong khoảng 12..288")
    json_limit = dashboard["max_json_request_bytes"]
    if isinstance(json_limit, bool) or not isinstance(json_limit, int) or not 1 <= json_limit <= 1048576:
        raise ValueError("dashboard.max_json_request_bytes must be in the range 1..1048576")
    if dashboard["default_language"] not in {"vi", "en"}:
        raise ValueError("dashboard.default_language phải là vi hoặc en")
    if not isinstance(dashboard["trust_proxy_headers"], bool):
        raise ValueError("dashboard.trust_proxy_headers phai la boolean")
    dashboard["cors_allowed_origins"] = _cors_allowed_origins(dashboard)
    dashboard["security_headers"] = _security_headers_cfg(dashboard)
    retention_days = dashboard["retention_days"]
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 0:
        raise ValueError("dashboard.retention_days phai la so nguyen khong am")
    keep_latest = dashboard["retention_keep_latest"]
    if isinstance(keep_latest, bool) or not isinstance(keep_latest, int) or not 0 <= keep_latest <= 10000:
        raise ValueError("dashboard.retention_keep_latest phai nam trong khoang 0..10000")
    if dashboard["export_ip_policy"] not in {"preserve", "mask"}:
        raise ValueError("dashboard.export_ip_policy phai la preserve hoac mask")
    if not isinstance(dashboard["export_review_notes"], bool):
        raise ValueError("dashboard.export_review_notes phai la boolean")
    export_retention = dashboard["export_retention_days"]
    if export_retention is not None and (
        isinstance(export_retention, bool) or not isinstance(export_retention, int)
        or export_retention < 0
    ):
        raise ValueError("dashboard.export_retention_days phai la so nguyen khong am hoac null")
    return dashboard


def _validate_security_test_ranges(values):
    ranges = {
        "ingest_wait_seconds": (12, 15),
        "ingest_poll_seconds": (1, 5),
        "indexer_timeout_seconds": (1, 5),
        "analysis_timeout_seconds": (1, 45),
        "analysis_max_tokens": (1024, 2048),
    }
    for key, (minimum, maximum) in ranges.items():
        value = values[key]
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            if key == "analysis_max_tokens":
                # 512 cut qwen2.5:7b reports mid-JSON (done_reason=length) -> fallback (#65 L20).
                raise ValueError("security_tests.analysis_max_tokens must be 1024..2048 "
                                 "(512 truncates the qwen2.5:7b report)")
            raise ValueError(f"security_tests.{key} is invalid")


def _security_tests_cfg(cfg):
    """Validate the local-only runner config without exposing its SSH identity."""
    configured = cfg.get("security_tests")
    if configured is None:
        return {}
    if not isinstance(configured, dict):
        raise ValueError("security_tests config phải là object")
    allowed = {
        "enabled", "attacker_host", "attacker_user", "victim_host", "ssh_identity_path",
        "ssh_port", "connect_timeout_seconds", "analysis_model", "ingest_wait_seconds",
        "ingest_poll_seconds", "indexer_timeout_seconds", "analysis_timeout_seconds",
        "analysis_max_tokens", "allowed_analysis_models",
    }
    unknown = set(configured) - allowed
    if unknown:
        raise ValueError("security_tests contains unsupported keys")
    if "enabled" in configured and not isinstance(configured["enabled"], bool):
        raise ValueError("security_tests.enabled phải là boolean")
    values = {
        "analysis_model": SECURITY_TEST_MODEL,
        "ingest_wait_seconds": 15,
        "ingest_poll_seconds": 2,
        "indexer_timeout_seconds": 5,
        "analysis_timeout_seconds": 45,
        "analysis_max_tokens": 2048,
    }
    values.update(configured)
    analysis_model = values["analysis_model"]
    if not isinstance(analysis_model, str) or not analysis_model.strip():
        raise ValueError("security_tests.analysis_model must be a non-empty model name")
    allowed_models = values.get("allowed_analysis_models")
    if allowed_models is not None:
        if (
            not isinstance(allowed_models, list) or not allowed_models
            or not all(isinstance(item, str) and item.strip() for item in allowed_models)
            or len(set(allowed_models)) != len(allowed_models)
        ):
            raise ValueError("security_tests.allowed_analysis_models must be a non-empty unique list")
        if analysis_model not in allowed_models:
            raise ValueError("security_tests.analysis_model must be in security_tests.allowed_analysis_models")
    _validate_security_test_ranges(values)
    return values


def _allowed_models(cfg):
    values = _dashboard_cfg(cfg).get("allowed_models", [])
    if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
        raise ValueError("dashboard.allowed_models phải là list không rỗng")
    return {model for model in values if not evaluation_only_window_model(model)}


def _resolve_window(body, now=None):
    now = now or datetime.now(timezone.utc)
    if "preset_seconds" in body:
        seconds = body["preset_seconds"]
        if isinstance(seconds, bool) or seconds not in PRESET_SECONDS:
            raise ValueError("preset_seconds không hợp lệ")
        end = now
        start = end - timedelta(seconds=seconds)
    else:
        start, end = body.get("start"), body.get("end")
    return validate_time_range(start, end, now=now)


def _resolve_language(body, dashboard_cfg):
    language = body.get("language", dashboard_cfg.get("default_language", "vi"))
    if language not in {"vi", "en"}:
        raise ValueError("language phải là vi hoặc en")
    return language


def _resolve_delivery_channel(body, runtime, *, require_ready=True):
    """Validate the requested delivery channel.

    ``require_ready=False`` only checks the value: used when *disabling* a schedule,
    which must always succeed even if the channel's local secret is missing (#65 L9).
    """
    channel = body.get("delivery_channel", "none")
    if channel not in {"none", TELEGRAM_CHANNEL, GMAIL_CHANNEL}:
        raise ValueError("delivery_channel không hợp lệ")
    if channel != "none" and require_ready:
        notifier = (
            runtime.telegram_notifier if channel == TELEGRAM_CHANNEL
            else runtime.gmail_notifier
        )
        status = notifier.status()
        if not status["enabled"] or not status["configured"]:
            label = "Telegram" if channel == TELEGRAM_CHANNEL else "Gmail"
            raise ValueError(f"{label} chưa được cấu hình hoặc chưa bật")
    return channel


def _model_list(cfg, *, timeout=None):
    allowed = _allowed_models(cfg)
    response = requests.get(
        f"{cfg['ollama']['base_url'].rstrip('/')}/api/tags",
        timeout=timeout or _dashboard_cfg(cfg).get("request_timeout_seconds", 30),
    )
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict) or not isinstance(body.get("models"), list):
        raise ValueError("Ollama /api/tags response không hợp lệ")
    output = []
    for item in body["models"]:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("model")
        if name not in allowed:
            continue
        details = item.get("details") if isinstance(item.get("details"), dict) else {}
        output.append({
            "name": name,
            "digest": item.get("digest", ""),
            "size": item.get("size", 0),
            "parameter_size": details.get("parameter_size", ""),
            "quantization_level": details.get("quantization_level", ""),
        })
    return output


def _dependency_result(request_fn):
    started = time.perf_counter()
    try:
        response, details = request_fn()
        response.raise_for_status()
        return {
            "status": "ok",
            "http_status": getattr(response, "status_code", None),
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "details": details(response),
        }
    except requests.Timeout:
        return {"status": "timeout", "latency_ms": round((time.perf_counter() - started) * 1000)}
    except (requests.RequestException, ValueError, TypeError, AttributeError, KeyError):
        return {"status": "unavailable", "latency_ms": round((time.perf_counter() - started) * 1000)}


def _dependency_health(cfg):
    timeout = _dashboard_cfg(cfg).get("request_timeout_seconds", 30)
    indexer = cfg["wazuh_indexer"]
    indexer_url = (
        f"{indexer.get('protocol', 'https')}://{indexer['host']}:{indexer['port']}/_cluster/health"
    )

    def ollama_request():
        response = requests.get(f"{cfg['ollama']['base_url'].rstrip('/')}/api/tags", timeout=timeout)
        return response, lambda item: {"model_count": len(item.json().get("models", []))}

    def indexer_request():
        response = requests.get(
            indexer_url,
            auth=(indexer["user"], indexer["password"]),
            verify=indexer.get("ca_bundle", indexer.get("verify_ssl", True)),
            timeout=timeout,
        )

        def details(item):
            body = item.json()
            if not isinstance(body, dict):
                raise ValueError("invalid indexer health")
            output = {key: body[key] for key in ("status", "number_of_nodes") if key in body}
            if "status" not in output:
                raise ValueError("missing indexer health status")
            return output

        return response, details

    return {"ollama": _dependency_result(ollama_request), "indexer": _dependency_result(indexer_request)}


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _extract_hostname(host_value):
    """Extract and normalize hostname from a Host header value."""
    if host_value.startswith("["):
        bracket_end = host_value.find("]")
        hostname = host_value[1:bracket_end] if bracket_end != -1 else host_value[1:]
    else:
        hostname = host_value.rsplit(":", 1)[0]
    return hostname.lower().rstrip(".")


def _is_allowed_host(hostname, allowed_origins):
    if hostname in _LOOPBACK_HOSTS:
        return True
    for origin in allowed_origins:
        origin_host = urlparse(origin).hostname
        if origin_host and origin_host.lower().rstrip(".") == hostname:
            return True
    return False


def _build_remediation_adapter(cfg, rem_cfg, planner):
    if rem_cfg["enabled"] and rem_cfg["execution_mode"] == "wazuh_active_response":
        probe_cfg = rem_cfg.get("endpoint_probe") or {}
        endpoint_probe = (
            SshEndpointProbe.from_config(probe_cfg, inventory=planner.inventory)
            if probe_cfg.get("enabled")
            else None
        )
        return WazuhBlockIpAdapter(
            cfg.get("wazuh") or {},
            allowed_live_agent_ids=rem_cfg["allowed_live_agent_ids"],
            network_policy=planner.network_policy,
            inventory=planner.inventory,
            nat_shared_source_ips=rem_cfg["nat_shared_source_ips"],
            min_wazuh_version=rem_cfg["min_wazuh_version"],
            endpoint_probe=endpoint_probe,
        )
    return StatefulFakeAdapter(initial_agents=_simulated_agent_states(planner.inventory))


def _simulated_agent_states(inventory):
    """fake_dry_run endpoint state mirrors the configured inventory.

    The fake adapter's built-in state is a test fixture (RFC 5737 IP), so with
    a real inventory every preflight reported target_state_drift and paused
    the execution. Real drift detection is the live adapter's job.
    """
    return {
        asset.agent_id: {
            "active": True,
            "inventory_revision": asset.inventory_revision,
            "ip_address": asset.ip_address,
        }
        for asset in inventory.assets()
    }


class RemediationMaintenanceLoop:
    """Opt-in daemon running durable remediation cleanups & stale lease reconciles."""

    def __init__(self, worker: RemediationWorker, *, poll_seconds: int = 15):
        self.worker = worker
        self.poll_seconds = max(5, int(poll_seconds))
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def run_once(self) -> None:
        self.worker.run_due_cleanups()
        self.worker.reconcile_stale_leases()

    def _loop(self) -> None:
        while not self.stop_event.wait(self.poll_seconds):
            try:
                self.run_once()
            except Exception:
                pass

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._loop, name="remediation-maintenance", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout)


class RemediationExecutorLoop:
    """Opt-in daemon that expires stale approvals and dispatches approved queued executions.

    Without it, a plan confirmed on /approvals stays 'queued' forever: the
    maintenance loop only runs cleanups and lease reconciles.
    """

    def __init__(self, worker: RemediationWorker, approval_service: ApprovalService, *, poll_seconds: int = 2):
        self.worker = worker
        self.approval_service = approval_service
        self.poll_seconds = max(1, int(poll_seconds))
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def run_once(self) -> list[dict]:
        self.approval_service.expire_stale()
        return self.worker.run_queued_executions()

    def _loop(self) -> None:
        while not self.stop_event.wait(self.poll_seconds):
            try:
                self.run_once()
            except Exception:
                logging.getLogger(__name__).exception("remediation executor loop iteration failed")

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._loop, name="remediation-executor", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout)


def create_app(config_path=DEFAULT_CONFIG, *, cfg=None, start_runtime=True):
    cfg = cfg or load_config(config_path)
    dashboard_cfg = _dashboard_cfg(cfg)
    cfg["dashboard"] = dashboard_cfg
    cfg["operator_auth"] = normalize_operator_auth_config(cfg)
    cfg["security_tests"] = _security_tests_cfg(cfg)
    if cfg["security_tests"]:
        dashboard_models = _allowed_models(cfg)
        security_models = cfg["security_tests"].get("allowed_analysis_models")
        if security_models is None:
            security_models = [
                model for model in dashboard_cfg.get("allowed_models", [])
                if model in dashboard_models
            ]
            cfg["security_tests"]["allowed_analysis_models"] = security_models
        if not set(security_models).issubset(dashboard_models):
            raise ValueError("security_tests.allowed_analysis_models must be a subset of dashboard.allowed_models")
        if cfg["security_tests"]["analysis_model"] not in security_models:
            raise ValueError("security_tests.analysis_model must be in security_tests.allowed_analysis_models")

    database_path = Path(dashboard_cfg.get("database_path", "dashboard_data/dashboard.db"))
    if not database_path.is_absolute():
        database_path = MODULE_DIR / database_path
    store = DashboardStore(database_path)
    operator_auth_service = OperatorAuthService(store, cfg)
    rem_store = RemediationStore(store)
    rem_cfg = normalize_remediation_config(cfg)
    inv_items = []
    for item in rem_cfg.get("inventory", []):
        inv_items.append(TargetAsset(
            asset_id=item["asset_id"],
            agent_id=item["agent_id"],
            hostname=item["hostname"],
            ip_address=item["ip_address"],
            os_family=item.get("os_family", "linux"),
            inventory_revision=item.get("inventory_revision", "rev-1"),
            protected=bool(item.get("protected", False)),
            role_tags=tuple(item.get("role_tags", ())),
        ))
    protected_ips = list(rem_cfg.get("protected_ips", []))
    for section in ("wazuh", "wazuh_indexer"):
        host_val = (cfg.get(section) or {}).get("host") if isinstance(cfg.get(section), dict) else None
        if isinstance(host_val, str):
            try:
                parsed_host = ipaddress.ip_address(host_val)
                if parsed_host.version == 4 and str(parsed_host) not in protected_ips:
                    protected_ips.append(str(parsed_host))
            except ValueError:
                pass
    protected_cidrs = list(rem_cfg.get("protected_cidrs", []))
    rem_planner = RemediationPlanner(
        AssetInventory(inv_items),
        ProtectedNetworkPolicy(protected_ips=protected_ips, protected_cidrs=protected_cidrs),
        ActionRegistry(),
    )
    rem_adapter = _build_remediation_adapter(cfg, rem_cfg, rem_planner)
    approval_service = ApprovalService(
        rem_store,
        operator_auth_service,
        rem_planner,
        execution_mode=getattr(rem_adapter, "execution_mode", "fake_dry_run"),
        max_evidence_age_seconds=rem_cfg["max_evidence_age_seconds"],
    )
    remediation_worker = RemediationWorker(
        rem_store,
        rem_planner.registry,
        operator_auth_service.create_worker_identity("remediation-worker-1"),
        rem_adapter,
        inventory=rem_planner.inventory,
        remediation_enabled=lambda: bool((cfg.get("remediation") or {}).get("enabled") is True),
        max_evidence_age_seconds=rem_cfg["max_evidence_age_seconds"],
    )
    remediation_maintenance = (
        RemediationMaintenanceLoop(remediation_worker, poll_seconds=rem_cfg["cleanup_poll_seconds"])
        if (start_runtime and rem_cfg["enabled"])
        else None
    )
    remediation_executor = (
        RemediationExecutorLoop(
            remediation_worker, approval_service, poll_seconds=rem_cfg["execution_poll_seconds"],
        )
        if rem_cfg["enabled"]
        else None
    )
    analysis_service = AnalysisService(cfg, background_rag=start_runtime)
    runtime = DashboardRuntime(
        store, cfg, analysis_service,
        poll_seconds=dashboard_cfg.get("worker_poll_seconds", 1),
    )
    security_test_runner = SecurityTestRunner(
        cfg, store=store, runtime=runtime, analysis_version=ANALYSIS_VERSION,
        model_provider=lambda: [
            item["name"] for item in _model_list(
                cfg, timeout=min(dashboard_cfg.get("request_timeout_seconds", 30), 5),
            )
        ],
    )

    app = Flask(__name__, static_folder=None)
    if dashboard_cfg["trust_proxy_headers"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_host=1, x_proto=1)

    app.config.update(
        DASHBOARD_CFG=cfg,
        DASHBOARD_STORE=store,
        OPERATOR_AUTH_SERVICE=operator_auth_service,
        REMEDIATION_STORE=rem_store,
        REMEDIATION_PLANNER=rem_planner,
        APPROVAL_SERVICE=approval_service,
        REMEDIATION_WORKER=remediation_worker,
        REMEDIATION_MAINTENANCE=remediation_maintenance,
        REMEDIATION_EXECUTOR=remediation_executor,
        DASHBOARD_RUNTIME=runtime,
        DASHBOARD_ANALYSIS_SERVICE=analysis_service,
        SECURITY_TEST_RUNNER=security_test_runner,
        MAX_JSON_BODY_BYTES=dashboard_cfg["max_json_request_bytes"],
        MAX_CONTENT_LENGTH=dashboard_cfg["max_json_request_bytes"],
        CORS_ALLOWED_ORIGINS=dashboard_cfg["cors_allowed_origins"],
        OPTIONAL_SECURITY_HEADERS=dashboard_cfg["security_headers"],
    )

    @app.before_request
    def _reject_non_loopback_host():
        orig = request.environ.get("werkzeug.proxy_fix.orig", {})
        raw_host = orig.get("HTTP_HOST") or request.host
        hostname = _extract_hostname(raw_host)
        allowed_origins = current_app.config["CORS_ALLOWED_ORIGINS"]
        if not _is_allowed_host(hostname, allowed_origins):
            return _error("Host header không hợp lệ", 421)
        rewritten = _extract_hostname(request.host)
        if rewritten != hostname and not _is_allowed_host(rewritten, allowed_origins):
            return _error("Host header không hợp lệ", 421)
        return None

    @app.before_request
    def _enforce_operator_auth():
        if request.method == "OPTIONS":
            return None
        auth = current_app.config["OPERATOR_AUTH_SERVICE"]
        if not auth.enabled:
            return None
        path = request.path
        if path in {"/", "/security-tests", "/approvals", "/api/auth/status", "/api/auth/login"} or path.startswith("/assets/"):
            return None
        if not path.startswith("/api/"):
            return _error("Not found", 404)

        session_ctx = auth.verify_session(request.cookies.get(auth.cookie_name))
        g.operator_session = session_ctx

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            auth.verify_csrf(session_ctx, request.headers.get("X-CSRF-Token"))

        if path in {"/api/auth/reauth", "/api/auth/logout", "/api/auth/revoke-all"}:
            return None
        if path == "/api/auth/audit":
            auth.require_permission(session_ctx, "admin_settings")
            return None
        if path.startswith("/api/remediation"):
            return None
        if request.method == "GET":
            auth.require_permission(session_ctx, "read")
            return None

        if (
            path.startswith("/api/notifications/")
            or path.startswith("/api/maintenance/")
            or path.startswith("/api/security-tests/")
            or path == "/api/schedule"
        ):
            auth.require_permission(session_ctx, "admin_settings")
        elif path == "/api/jobs/review/bulk" or (path.startswith("/api/jobs/") and path.endswith("/review")):
            auth.require_permission(session_ctx, "review")
        elif path.startswith("/api/jobs") or path.startswith("/api/deliveries/") or path == "/api/ip-analysis":
            auth.require_permission(session_ctx, "investigate")
        else:
            auth.require_permission(session_ctx, "admin_settings")
        return None

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        optional_headers = current_app.config["OPTIONAL_SECURITY_HEADERS"]
        if optional_headers["permissions_policy"]:
            response.headers["Permissions-Policy"] = optional_headers["permissions_policy"]
        if optional_headers["hsts"] and request.is_secure:
            response.headers["Strict-Transport-Security"] = optional_headers["hsts"]
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            origin = request.headers.get("Origin")
            try:
                normalized_origin = _normalize_origin(origin) if origin else None
            except ValueError:
                normalized_origin = None
            if normalized_origin in current_app.config["CORS_ALLOWED_ORIGINS"]:
                response.headers["Access-Control-Allow-Origin"] = normalized_origin
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, OPTIONS"
                allow_headers = (
                    "Content-Type, X-CSRF-Token"
                    if current_app.config["OPERATOR_AUTH_SERVICE"].enabled
                    else "Content-Type"
                )
                response.headers["Access-Control-Allow-Headers"] = allow_headers
                response.headers["Access-Control-Max-Age"] = "600"
                response.vary.add("Origin")
        elif request.path in {"/", "/security-tests", "/approvals"} or request.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(OperatorAuthError)
    def operator_auth_error(exc):
        return jsonify({"error": str(exc), "code": exc.code}), exc.http_status

    @app.errorhandler(ApprovalError)
    def approval_error(exc):
        return jsonify({"error": str(exc), "code": exc.code}), exc.http_status

    @app.errorhandler(RemediationPolicyError)
    def remediation_policy_error(exc):
        return jsonify({"error": str(exc), "code": exc.code}), 422

    # #65 L24: IndexerSearchError kế thừa ValueError nhưng là sự cố upstream (mất kết nối,
    # response hỏng) → 502, không phải request sai 422. Flask chọn handler theo MRO cụ thể nhất.
    @app.errorhandler(IndexerSearchError)
    def indexer_search_error(exc):
        return _error(exc, 502)

    @app.errorhandler(ValueError)
    def value_error(exc):
        return _error(exc, 422)

    @app.errorhandler(RequestEntityTooLarge)
    def request_entity_too_large(exc):
        return _error("JSON request body is too large", 413)

    @app.errorhandler(KeyError)
    def key_error(exc):
        return _error("Không tìm thấy resource", 404)

    app.register_blueprint(ui_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(approvals_bp)
    app.register_blueprint(jobs_bp)
    app.register_blueprint(ip_analysis_bp)
    app.register_blueprint(security_tests_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(maintenance_bp)

    if start_runtime:
        analysis_service.warm_rag()
        runtime.start()
        atexit.register(runtime.stop)
        if remediation_maintenance is not None:
            remediation_maintenance.start()
            atexit.register(remediation_maintenance.stop)
        if remediation_executor is not None:
            remediation_executor.start()
            atexit.register(remediation_executor.stop)
    return app


def main():
    from waitress import serve

    app = create_app()
    dashboard_cfg = app.config["DASHBOARD_CFG"]["dashboard"]
    serve(app, host=dashboard_cfg["host"], port=dashboard_cfg["port"])


if __name__ == "__main__":
    main()
