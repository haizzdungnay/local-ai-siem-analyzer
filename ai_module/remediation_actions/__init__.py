"""Action registry and fake dry-run adapters for bounded remediation plans (R2.2 / #17)."""

from remediation_actions.registry import (
    DEFAULT_BLOCK_TTL_SECONDS,
    MAX_BLOCK_TTL_SECONDS,
    MAX_TARGETS_PER_PLAN,
    MAX_WRITE_STEPS,
    MIN_BLOCK_TTL_SECONDS,
    PLAN_SCHEMA_VERSION,
    REMEDIATION_POLICY_VERSION,
    ActionRegistry,
    ActionSpec,
    FakeBlockIpAdapter,
    RemediationPolicyError,
)
from remediation_actions.wazuh_adapter import (
    SshEndpointProbe,
    WazuhBlockIpAdapter,
    normalize_remediation_config,
)

__all__ = [
    "REMEDIATION_POLICY_VERSION",
    "PLAN_SCHEMA_VERSION",
    "DEFAULT_BLOCK_TTL_SECONDS",
    "MIN_BLOCK_TTL_SECONDS",
    "MAX_BLOCK_TTL_SECONDS",
    "MAX_WRITE_STEPS",
    "MAX_TARGETS_PER_PLAN",
    "RemediationPolicyError",
    "ActionSpec",
    "FakeBlockIpAdapter",
    "ActionRegistry",
    "SshEndpointProbe",
    "WazuhBlockIpAdapter",
    "normalize_remediation_config",
]
