"""Immutable remediation plan builder, canonical hashing, inventory & network policy (R2.2 / #17)."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dashboard_time import format_utc, parse_utc
from investigation_service import _verify_receipt_hash
from remediation_actions.registry import (
    MAX_BLOCK_TTL_SECONDS,
    MAX_TARGETS_PER_PLAN,
    MAX_WRITE_STEPS,
    MIN_BLOCK_TTL_SECONDS,
    PLAN_SCHEMA_VERSION,
    REMEDIATION_POLICY_VERSION,
    ActionRegistry,
    RemediationPolicyError,
)


_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ASSET_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_PROTECTED_ASSET_ROLES = frozenset({
    "manager",
    "wazuh_manager",
    "siem",
    "indexer",
    "opensearch",
    "operator",
    "gateway",
    "dns",
    "domain_controller",
})

_ALWAYS_PROTECTED_CIDRS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
)


def _clean_text(value: Any, max_len: int = 160) -> str:
    return _CONTROL_RE.sub(" ", str(value or "")).strip()[:max_len]


def _validate_nonbool_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise RemediationPolicyError("invalid_plan_payload", f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _assert_canonical_value(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise RemediationPolicyError("invalid_plan_payload", f"Non-finite float at {path}")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_canonical_value(item, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise RemediationPolicyError("invalid_plan_payload", f"Non-string JSON key at {path}")
            _assert_canonical_value(item, f"{path}.{key}")
        return
    raise RemediationPolicyError("invalid_plan_payload", f"Unsupported canonical JSON type at {path}")


def canonical_plan_bytes(payload: Any) -> bytes:
    """Serialize a canonical remediation plan deterministically (rejects NaN/Inf/unknown types)."""
    _assert_canonical_value(payload)
    try:
        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RemediationPolicyError("invalid_plan_payload", f"Canonical serialization failed: {exc}") from exc
    return serialized.encode("utf-8")


def compute_plan_sha256(payload: Any) -> str:
    return hashlib.sha256(canonical_plan_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class TargetAsset:
    """Server-owned inventory entry binding agent identity, network IP, and revision."""

    asset_id: str
    agent_id: str
    hostname: str
    ip_address: str
    os_family: str = "linux"
    inventory_revision: str = "rev-1"
    protected: bool = False
    role_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.asset_id, str) or not _ASSET_ID_RE.fullmatch(self.asset_id):
            raise ValueError("Invalid asset_id")
        if not isinstance(self.agent_id, str) or not _AGENT_ID_RE.fullmatch(self.agent_id):
            raise ValueError("Invalid agent_id")
        parsed = ipaddress.ip_address(self.ip_address)
        if parsed.version != 4 or str(parsed) != self.ip_address:
            raise ValueError("TargetAsset ip_address must be a canonical IPv4 string")
        if not isinstance(self.inventory_revision, str) or not self.inventory_revision.strip():
            raise ValueError("Invalid inventory_revision")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "agent_id": self.agent_id,
            "hostname": _clean_text(self.hostname, 128),
            "ip_address": self.ip_address,
            "os_family": _clean_text(self.os_family, 32),
            "inventory_revision": self.inventory_revision,
        }


class AssetInventory:
    """Backend-owned map of managed victim/infrastructure assets."""

    def __init__(self, assets: list[TargetAsset] | tuple[TargetAsset, ...] = ()):
        self._by_agent: dict[str, TargetAsset] = {}
        for asset in assets:
            if asset.agent_id in self._by_agent:
                raise ValueError(f"Duplicate agent_id in inventory: {asset.agent_id}")
            self._by_agent[asset.agent_id] = asset

    def assets(self) -> tuple[TargetAsset, ...]:
        return tuple(self._by_agent.values())

    def resolve(self, agent_id: Any, *, expected_revision: str | None = None) -> TargetAsset:
        if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
            raise RemediationPolicyError("target_not_in_inventory", "Invalid target_agent_id")
        asset = self._by_agent.get(agent_id)
        if asset is None:
            raise RemediationPolicyError(
                "target_not_in_inventory",
                f"Agent '{agent_id}' is not present in server inventory",
            )
        if expected_revision is not None and expected_revision != asset.inventory_revision:
            raise RemediationPolicyError(
                "target_revision_mismatch",
                f"Inventory revision mismatch for agent '{agent_id}'",
            )
        lowered_tags = {tag.strip().lower() for tag in asset.role_tags if isinstance(tag, str)}
        if asset.protected or (lowered_tags & _PROTECTED_ASSET_ROLES):
            raise RemediationPolicyError(
                "protected_target",
                f"Agent '{agent_id}' belongs to protected infrastructure and cannot be targeted",
            )
        return asset


class ProtectedNetworkPolicy:
    """Backend-owned blocklist protecting SIEM/management/gateway/DNS and host networks."""

    def __init__(
        self,
        *,
        protected_ips: tuple[str, ...] | list[str] = (),
        protected_cidrs: tuple[str, ...] | list[str] = (),
    ):
        self.protected_ips = tuple(str(ipaddress.IPv4Address(ip)) for ip in protected_ips)
        self.protected_networks = _ALWAYS_PROTECTED_CIDRS + tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in protected_cidrs
        )

    def assert_blockable_source_ip(self, source_ip: str, target_asset: TargetAsset) -> None:
        parsed = ipaddress.IPv4Address(source_ip)
        if str(parsed) == target_asset.ip_address:
            raise RemediationPolicyError(
                "protected_source_ip",
                "Cannot block the victim target's own IP address",
            )
        if str(parsed) in self.protected_ips:
            raise RemediationPolicyError(
                "protected_source_ip",
                f"Source IP {source_ip} belongs to protected infrastructure",
            )
        for network in self.protected_networks:
            if parsed in network:
                raise RemediationPolicyError(
                    "protected_source_ip",
                    f"Source IP {source_ip} falls inside protected network {network}",
                )


def _verify_evidence_for_plan(
    *,
    request_id: str,
    target_agent_id: str,
    evidence_snapshot: Any,
    receipts: Any,
) -> tuple[str, list[dict[str, Any]]]:
    if not isinstance(evidence_snapshot, dict):
        raise RemediationPolicyError("insufficient_evidence", "evidence_snapshot must be an object")
    if evidence_snapshot.get("request_id") != request_id:
        raise RemediationPolicyError("tampered_evidence", "evidence_snapshot request_id mismatch")

    expected_snap_sha = evidence_snapshot.get("snapshot_sha256")
    if isinstance(expected_snap_sha, str) and expected_snap_sha:
        body = {k: v for k, v in evidence_snapshot.items() if k != "snapshot_sha256"}
        if compute_plan_sha256(body) != expected_snap_sha:
            raise RemediationPolicyError("tampered_evidence", "evidence_snapshot_sha256 verification failed")

    overall = evidence_snapshot.get("overall_status")
    if overall == "partial":
        raise RemediationPolicyError(
            "partial_evidence",
            "Partial investigation evidence cannot authorize write remediation",
        )
    if overall != "complete":
        raise RemediationPolicyError(
            "insufficient_evidence",
            f"Complete investigation evidence is required (got '{overall}')",
        )

    raw_receipts = evidence_snapshot.get("receipts") if receipts is None else receipts
    if not isinstance(raw_receipts, list) or not raw_receipts:
        raise RemediationPolicyError("insufficient_evidence", "At least one verified receipt is required")
    snapshot_receipt_ids = evidence_snapshot.get("receipt_ids")
    allowed_snapshot_ids = set(snapshot_receipt_ids) if isinstance(snapshot_receipt_ids, list) else None

    evidence_refs: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    agent_matched = False

    for rcpt in raw_receipts:
        if not isinstance(rcpt, dict) or not _verify_receipt_hash(rcpt):
            raise RemediationPolicyError("tampered_evidence", "Receipt failed integrity verification")
        if rcpt.get("request_id") != request_id:
            raise RemediationPolicyError("tampered_evidence", "Receipt request_id mismatch")
        if allowed_snapshot_ids is not None and rcpt.get("receipt_id") not in allowed_snapshot_ids:
            raise RemediationPolicyError("tampered_evidence", "Receipt is not referenced in evidence_snapshot")
        cov = rcpt.get("coverage") or {}
        status = rcpt.get("status")
        if status == "partial" or cov.get("truncated") is True:
            raise RemediationPolicyError("partial_evidence", "Truncated/partial receipt cannot authorize remediation")
        if status != "complete" or cov.get("complete") is not True or cov.get("retention_sufficient") is False:
            raise RemediationPolicyError("insufficient_evidence", "Receipt lacks complete verified coverage")

        scope = rcpt.get("scope") or {}
        if scope.get("agent_id") == target_agent_id:
            agent_matched = True

        rid = str(rcpt.get("receipt_id") or "")
        if not rid or rid in seen_ids:
            raise RemediationPolicyError("tampered_evidence", "Duplicate or missing receipt_id")
        seen_ids.add(rid)
        evidence_refs.append({
            "evidence_id": str(rcpt.get("receipt_id")),
            "receipt_id": rid,
            "receipt_sha256": str(rcpt.get("receipt_sha256")),
            "tool_id": str(rcpt.get("tool_id") or ""),
            "tool_version": str(rcpt.get("tool_version") or ""),
        })

    if not agent_matched:
        raise RemediationPolicyError(
            "insufficient_evidence",
            f"No verified receipt covers target agent '{target_agent_id}'",
        )

    evidence_refs.sort(key=lambda item: item["receipt_id"])
    snap_sha = str(expected_snap_sha or compute_plan_sha256(evidence_snapshot))
    return snap_sha, evidence_refs


def _build_bilingual_presentation(canonical_payload: dict[str, Any]) -> dict[str, Any]:
    """Derive human-readable VI/EN cards strictly from validated canonical payload."""
    target = canonical_payload["target"]
    step_summaries_vi = []
    step_summaries_en = []
    for step in canonical_payload["steps"]:
        params = step["parameters"]
        ip = params["source_ip"]
        ttl = params["ttl_seconds"]
        step_summaries_vi.append(
            f"Bước {step['step_index']}: Chặn tạm IP nguồn {ip} trong {ttl}s (rollback: {step['rollback']['action_id']})"
        )
        step_summaries_en.append(
            f"Step {step['step_index']}: Temporarily block source IP {ip} for {ttl}s (rollback: {step['rollback']['action_id']})"
        )
    return {
        "vi": {
            "title": f"Kế hoạch khắc phục giả lập trên {target['hostname']} ({target['agent_id']})",
            "target_summary": f"Agent {target['agent_id']} ({target['hostname']}, IP {target['ip_address']}, rev {target['inventory_revision']})",
            "steps": step_summaries_vi,
            "expires_at_utc": canonical_payload["expires_at_utc"],
            "execution_mode_notice": "DRY-RUN GIẢ LẬP (R2): chưa kích hoạt script ghi thật.",
        },
        "en": {
            "title": f"Simulated remediation plan on {target['hostname']} ({target['agent_id']})",
            "target_summary": f"Agent {target['agent_id']} ({target['hostname']}, IP {target['ip_address']}, rev {target['inventory_revision']})",
            "steps": step_summaries_en,
            "expires_at_utc": canonical_payload["expires_at_utc"],
            "execution_mode_notice": "SIMULATED DRY-RUN (R2): live write executor is disabled.",
        },
    }


def extract_playbook_remediation_candidates(branch: Any) -> list[dict[str, Any]]:
    """Read only optional branch.remediation; prose branches[].actions is never executable."""
    if not isinstance(branch, dict):
        raise RemediationPolicyError("invalid_plan_payload", "Playbook branch must be an object")
    raw = branch.get("remediation")
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_WRITE_STEPS:
        raise RemediationPolicyError("invalid_plan_payload", "branch.remediation must be a bounded list")
    candidates: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise RemediationPolicyError("invalid_plan_payload", f"branch.remediation[{idx}] must be an object")
        allowed = {"action_id", "target_role", "parameters", "reason"}
        unknown = set(entry) - allowed
        if unknown:
            raise RemediationPolicyError(
                "invalid_plan_payload",
                f"branch.remediation[{idx}] contains unsupported fields: {sorted(unknown)}",
            )
        action_id = entry.get("action_id")
        if not isinstance(action_id, str) or not action_id.strip():
            raise RemediationPolicyError("invalid_plan_payload", f"branch.remediation[{idx}] requires action_id")
        params = entry.get("parameters") or {}
        if not isinstance(params, dict):
            raise RemediationPolicyError("invalid_plan_payload", f"branch.remediation[{idx}].parameters must be an object")
        candidates.append({
            "action_id": action_id.strip(),
            "target_role": _clean_text(entry.get("target_role", "agent"), 32),
            "parameters": copy.deepcopy(params),
            "reason": _clean_text(entry.get("reason", ""), 200),
            "advisory_only": True,
        })
    return candidates


def compare_plans_for_reapproval(old_bundle: dict[str, Any], new_bundle: dict[str, Any]) -> dict[str, Any]:
    """Compare two canonical plan payloads and report every security-relevant difference."""
    old_canon = old_bundle.get("canonical_payload") or {}
    new_canon = new_bundle.get("canonical_payload") or {}
    old_sha = compute_plan_sha256(old_canon)
    new_sha = compute_plan_sha256(new_canon)
    changed_fields = sorted(
        key for key in set(old_canon) | set(new_canon) if old_canon.get(key) != new_canon.get(key)
    )
    return {
        "requires_reapproval": old_sha != new_sha,
        "old_plan_sha256": old_sha,
        "new_plan_sha256": new_sha,
        "changed_fields": changed_fields,
    }


class RemediationPlanner:
    """Backend planner translating model action proposals into canonical immutable contracts."""

    def __init__(
        self,
        inventory: AssetInventory,
        network_policy: ProtectedNetworkPolicy,
        registry: ActionRegistry | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self.inventory = inventory
        self.network_policy = network_policy
        self.registry = registry or ActionRegistry()
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def build_plan(
        self,
        *,
        request_id: str,
        target_agent_id: str,
        expected_inventory_revision: str | None,
        proposed_steps: Any,
        evidence_snapshot: dict[str, Any],
        receipts: list[dict[str, Any]] | None = None,
        plan_version: int = 1,
        plan_ttl_seconds: int = 600,
        max_execution_seconds: int = 900,
        model_confidence: float | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            raise RemediationPolicyError("invalid_plan_payload", "Invalid request_id")
        checked_version = _validate_nonbool_int(plan_version, "plan_version", 1, 10000)
        checked_plan_ttl = _validate_nonbool_int(plan_ttl_seconds, "plan_ttl_seconds", 60, 600)
        checked_exec_ttl = _validate_nonbool_int(max_execution_seconds, "max_execution_seconds", 60, 900)

        if not isinstance(proposed_steps, list) or not 1 <= len(proposed_steps) <= MAX_WRITE_STEPS:
            raise RemediationPolicyError(
                "invalid_plan_payload",
                f"proposed_steps must contain 1..{MAX_WRITE_STEPS} steps",
            )

        target = self.inventory.resolve(target_agent_id, expected_revision=expected_inventory_revision)
        snapshot_sha256, evidence_refs = _verify_evidence_for_plan(
            request_id=request_id,
            target_agent_id=target.agent_id,
            evidence_snapshot=evidence_snapshot,
            receipts=receipts,
        )

        canonical_steps: list[dict[str, Any]] = []
        highest_risk = "low"
        risk_rank = {"low": 0, "medium": 1, "high": 2}
        requires_step_up = False

        for idx, raw_step in enumerate(proposed_steps, start=1):
            if not isinstance(raw_step, dict):
                raise RemediationPolicyError("invalid_plan_payload", f"Step {idx} must be an object")
            unknown_step = set(raw_step) - {"action_id", "parameters"}
            if unknown_step:
                raise RemediationPolicyError(
                    "invalid_plan_payload",
                    f"Step {idx} contains unsupported fields: {sorted(unknown_step)}",
                )
            spec, clean_params = self.registry.validate_action_parameters(
                raw_step.get("action_id"),
                raw_step.get("parameters"),
            )
            self.network_policy.assert_blockable_source_ip(clean_params["source_ip"], target)

            if risk_rank[spec.risk_level] > risk_rank[highest_risk]:
                highest_risk = spec.risk_level
            if spec.requires_step_up:
                requires_step_up = True

            idempotency_key = hashlib.sha256(
                canonical_plan_bytes({
                    "request_id": request_id,
                    "plan_version": checked_version,
                    "step_index": idx,
                    "action_id": spec.action_id,
                    "parameters": clean_params,
                })
            ).hexdigest()

            canonical_steps.append({
                "step_index": idx,
                "idempotency_key": idempotency_key,
                "action_id": spec.action_id,
                "action_version": spec.version,
                "parameters": clean_params,
                "script_name": spec.script_name,
                "script_sha256": spec.script_sha256,
                "schema_sha256": spec.schema_sha256,
                "handler_sha256": spec.handler_sha256,
                "policy_sha256": spec.policy_sha256,
                "preconditions": list(spec.preconditions),
                "verifier": copy.deepcopy(spec.verifier),
                "retry_policy": copy.deepcopy(spec.retry_policy),
                "rollback": copy.deepcopy(spec.rollback_spec),
            })

        now_dt = parse_utc(now if now is not None else self._clock(), "now")
        created_at = format_utc(now_dt)
        expires_at = format_utc(now_dt + timedelta(seconds=checked_plan_ttl))

        # Note: canonical_payload intentionally excludes UI presentation, model confidence, and grant IDs.
        canonical_payload = {
            "schema_version": PLAN_SCHEMA_VERSION,
            "policy_version": REMEDIATION_POLICY_VERSION,
            "request_id": request_id,
            "plan_version": checked_version,
            "created_at_utc": created_at,
            "expires_at_utc": expires_at,
            "max_execution_seconds": checked_exec_ttl,
            "target": target.to_canonical_dict(),
            "evidence_snapshot_sha256": snapshot_sha256,
            "evidence_refs": evidence_refs,
            "risk_level": highest_risk,
            "requires_step_up": requires_step_up,
            "steps": canonical_steps,
        }
        plan_sha256 = compute_plan_sha256(canonical_payload)
        plan_id = f"plan-{plan_sha256[:16]}-v{checked_version}"

        advisory_confidence = None
        if isinstance(model_confidence, (int, float)) and not isinstance(model_confidence, bool):
            if not (math.isnan(model_confidence) or math.isinf(model_confidence)):
                advisory_confidence = float(model_confidence)

        return {
            "plan_id": plan_id,
            "request_id": request_id,
            "plan_version": checked_version,
            "plan_sha256": plan_sha256,
            "execution_mode": "fake_dry_run",
            "canonical_payload": canonical_payload,
            "presentation": _build_bilingual_presentation(canonical_payload),
            "advisory_metadata": {
                "model_confidence": advisory_confidence,
                "confidence_grants_authority": False,
            },
        }
