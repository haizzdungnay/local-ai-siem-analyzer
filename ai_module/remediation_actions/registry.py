"""Fixed catalog of pre-reviewed remediation actions and fake dry-run adapters (R2.2 / #17)."""
from __future__ import annotations

import copy
import hashlib
import inspect
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from investigation_service import _build_default_catalog


REMEDIATION_POLICY_VERSION = "remediation-policy-v1"
PLAN_SCHEMA_VERSION = "remediation-plan-v1"
DEFAULT_BLOCK_TTL_SECONDS = 300
MIN_BLOCK_TTL_SECONDS = 60
MAX_BLOCK_TTL_SECONDS = 600
MAX_WRITE_STEPS = 3
MAX_TARGETS_PER_PLAN = 1

_DISALLOWED_GENERIC_ACTIONS = frozenset({
    "shell",
    "exec",
    "execute",
    "ssh",
    "bash",
    "sh",
    "powershell",
    "pwsh",
    "cmd",
    "command",
    "run_command",
    "script",
    "eval",
    "sudo",
})

_BLOCK_IP_SCRIPT_SPEC = {
    "script_name": "wazuh-active-response-block-ip-temp",
    "runtime": "wazuh_active_response_linux_v1",
    "effect": "temporary_firewall_drop_source_ip",
    "cleanup_on_ttl": True,
}
_PACKAGED_BLOCK_IP_SCRIPT_PATH = (
    Path(__file__).resolve().parents[2]
    / "scripts"
    / "wazuh_active_response"
    / "wazuh-active-response-block-ip-temp.sh"
)


def _compute_script_file_sha256(path: Path) -> str:
    """Compute normalized LF SHA-256 digest of the packaged Active Response script."""
    if not path.is_file():
        raise FileNotFoundError(f"Packaged remediation script not found: {path}")
    normalized = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized).hexdigest()


class RemediationPolicyError(ValueError):
    """Typed remediation planner/policy error preserving machine-readable code."""

    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None):
        self.code = str(code)
        self.details = dict(details or {})
        super().__init__(str(message))


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _validate_block_source_ip_params(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise RemediationPolicyError("invalid_parameters", "Action parameters must be an object")
    allowed = {"source_ip", "ttl_seconds"}
    unknown = set(params) - allowed
    if unknown:
        raise RemediationPolicyError(
            "invalid_parameters",
            f"Action parameters contain unsupported fields: {sorted(unknown)}",
        )
    raw_ip = params.get("source_ip")
    if not isinstance(raw_ip, str) or not raw_ip or raw_ip != raw_ip.strip():
        raise RemediationPolicyError("invalid_parameters", "source_ip must be a canonical IPv4 string")
    try:
        parsed = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise RemediationPolicyError("invalid_parameters", "source_ip must be a valid IPv4 address") from exc
    if parsed.version != 4 or str(parsed) != raw_ip:
        raise RemediationPolicyError("invalid_parameters", "source_ip must be a canonical IPv4 address")

    ttl = params.get("ttl_seconds", DEFAULT_BLOCK_TTL_SECONDS)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not MIN_BLOCK_TTL_SECONDS <= ttl <= MAX_BLOCK_TTL_SECONDS:
        raise RemediationPolicyError(
            "invalid_parameters",
            f"ttl_seconds must be an integer in {MIN_BLOCK_TTL_SECONDS}..{MAX_BLOCK_TTL_SECONDS}",
        )
    return {"source_ip": str(parsed), "ttl_seconds": ttl}


class FakeBlockIpAdapter:
    """In-memory fake/dry-run executor adapter used through R2 before live R4."""

    adapter_version = "fake-block-ip-v1"

    def execute(
        self,
        *,
        execution_id: str,
        target_agent_id: str,
        source_ip: str,
        ttl_seconds: int,
        idempotency_key: str,
    ) -> dict[str, Any]:
        checked = _validate_block_source_ip_params({"source_ip": source_ip, "ttl_seconds": ttl_seconds})
        handle = f"fake-ar:{execution_id}:{target_agent_id}:{checked['source_ip']}"
        return {
            "execution_mode": "fake_dry_run",
            "simulated": True,
            "adapter_version": self.adapter_version,
            "resource_handle": handle,
            "idempotency_key": idempotency_key,
            "target_agent_id": target_agent_id,
            "source_ip": checked["source_ip"],
            "ttl_seconds": checked["ttl_seconds"],
            "effect": "simulated_ip_block",
            "rollback_action": "unblock_source_ip_temporary",
        }

    def rollback(
        self,
        *,
        execution_id: str,
        resource_handle: str,
        target_agent_id: str,
        source_ip: str,
    ) -> dict[str, Any]:
        return {
            "execution_mode": "fake_dry_run",
            "simulated": True,
            "adapter_version": self.adapter_version,
            "execution_id": execution_id,
            "resource_handle": resource_handle,
            "target_agent_id": target_agent_id,
            "source_ip": source_ip,
            "effect": "simulated_ip_unblock",
        }


@dataclass(frozen=True)
class ActionSpec:
    """Immutable catalog specification for a pre-reviewed remediation action."""

    action_id: str
    version: str
    description: str
    risk_level: str
    requires_step_up: bool
    script_name: str
    script_sha256: str
    input_schema: dict[str, Any]
    preconditions: tuple[str, ...]
    verifier: dict[str, Any]
    retry_policy: dict[str, Any]
    rollback_spec: dict[str, Any]
    expected_effect: str
    kind: str = "write"
    schema_sha256: str = field(init=False)
    handler_sha256: str = field(init=False)
    policy_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "schema_sha256", _canonical_sha256(self.input_schema))
        sources = "\n".join((
            inspect.getsource(_validate_block_source_ip_params),
            inspect.getsource(FakeBlockIpAdapter.execute),
            inspect.getsource(FakeBlockIpAdapter.rollback),
        ))
        object.__setattr__(self, "handler_sha256", hashlib.sha256(sources.encode("utf-8")).hexdigest())
        policy_doc = {
            "policy_version": REMEDIATION_POLICY_VERSION,
            "action_id": self.action_id,
            "version": self.version,
            "kind": self.kind,
            "risk_level": self.risk_level,
            "requires_step_up": self.requires_step_up,
            "script_name": self.script_name,
            "script_sha256": self.script_sha256,
            "preconditions": list(self.preconditions),
            "verifier": self.verifier,
            "retry_policy": self.retry_policy,
            "rollback_spec": self.rollback_spec,
            "max_write_steps": MAX_WRITE_STEPS,
            "max_targets_per_plan": MAX_TARGETS_PER_PLAN,
            "min_ttl_seconds": MIN_BLOCK_TTL_SECONDS,
            "max_ttl_seconds": MAX_BLOCK_TTL_SECONDS,
        }
        object.__setattr__(self, "policy_sha256", _canonical_sha256(policy_doc))

    def catalog_metadata(self) -> dict[str, Any]:
        return {
            "tool_id": self.action_id,
            "action_id": self.action_id,
            "version": self.version,
            "kind": self.kind,
            "capability": self.kind,
            "risk_level": self.risk_level,
            "requires_step_up": self.requires_step_up,
            "script_name": self.script_name,
            "script_sha256": self.script_sha256,
            "schema_sha256": self.schema_sha256,
            "handler_sha256": self.handler_sha256,
            "policy_sha256": self.policy_sha256,
            "policy_version": REMEDIATION_POLICY_VERSION,
            "inputSchema": copy.deepcopy(self.input_schema),
            "description": self.description,
        }


class ActionRegistry:
    """Backend-owned allowlisted action catalog (MVP contains only temporary IP block)."""

    def __init__(self) -> None:
        block_spec = ActionSpec(
            action_id="block_source_ip_temporary",
            version="1.0.0",
            description="Temporarily block a hostile IPv4 source on one Linux lab victim agent (fake dry-run in R2).",
            risk_level="medium",
            requires_step_up=True,
            script_name=_BLOCK_IP_SCRIPT_SPEC["script_name"],
            script_sha256=_compute_script_file_sha256(_PACKAGED_BLOCK_IP_SCRIPT_PATH),
            input_schema={
                "type": "object",
                "properties": {
                    "source_ip": {"type": "string", "description": "Attacker IPv4 address to block"},
                    "ttl_seconds": {
                        "type": "integer",
                        "minimum": MIN_BLOCK_TTL_SECONDS,
                        "maximum": MAX_BLOCK_TTL_SECONDS,
                        "default": DEFAULT_BLOCK_TTL_SECONDS,
                    },
                },
                "required": ["source_ip"],
                "additionalProperties": False,
            },
            preconditions=(
                "target_agent_active",
                "source_ip_not_protected",
                "evidence_receipt_complete",
            ),
            verifier={
                "kind": "firewall_rule_present",
                "timeout_seconds": 30,
                "mode": "fake_dry_run",
            },
            retry_policy={"max_retries": 1, "extends_ttl": False},
            rollback_spec={
                "action_id": "unblock_source_ip_temporary",
                "automatic_on_ttl": True,
                "mode": "fake_dry_run",
            },
            expected_effect="Temporary inbound drop rule for validated attacker IPv4 with bounded TTL rollback.",
        )
        self._actions: dict[str, ActionSpec] = {block_spec.action_id: block_spec}
        self._validators = {block_spec.action_id: _validate_block_source_ip_params}
        self._adapters = {block_spec.action_id: FakeBlockIpAdapter()}

    def get_action(self, action_id: Any) -> ActionSpec:
        if not isinstance(action_id, str) or not action_id.strip():
            raise RemediationPolicyError("invalid_parameters", "action_id must be a non-empty string")
        normalized = action_id.strip().lower()
        if normalized in _DISALLOWED_GENERIC_ACTIONS or any(
            token in normalized for token in ("shell", "ssh", "exec", "command", "powershell", "bash")
        ):
            raise RemediationPolicyError(
                "action_not_allowed",
                f"Action '{action_id[:64]}' violates read-only/allowlist policy (generic command/shell disallowed)",
            )
        spec = self._actions.get(action_id)
        if spec is None:
            raise RemediationPolicyError(
                "needs_tool_development",
                f"Action '{action_id[:64]}' is not registered in the reviewed remediation catalog",
            )
        return spec

    def validate_action_parameters(self, action_id: Any, parameters: Any) -> tuple[ActionSpec, dict[str, Any]]:
        spec = self.get_action(action_id)
        validator = self._validators[spec.action_id]
        return spec, validator(parameters)

    def get_fake_adapter(self, action_id: str) -> FakeBlockIpAdapter:
        spec = self.get_action(action_id)
        return self._adapters[spec.action_id]

    def list_write_actions(self) -> list[dict[str, Any]]:
        return [spec.catalog_metadata() for spec in self._actions.values()]

    def unified_catalog(self) -> dict[str, dict[str, Any]]:
        """Combine reviewed R1 read tools and R2 write action facades with digests."""
        read_catalog = _build_default_catalog()
        combined: dict[str, dict[str, Any]] = {}
        for tool_id, read_spec in read_catalog.items():
            meta = read_spec.catalog_metadata()
            meta["kind"] = "read"
            meta["policy_sha256"] = _canonical_sha256({
                "policy_version": meta["policy_version"],
                "capability": "read",
                "field_allowlist": meta["field_allowlist"],
            })
            combined[tool_id] = meta
        for action_id, write_spec in self._actions.items():
            combined[action_id] = write_spec.catalog_metadata()
        return combined
