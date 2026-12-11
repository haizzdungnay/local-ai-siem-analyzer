"""Stdio & in-process MCP adapter for read-only SIEM investigation tools (R1.1 / #14)."""
from __future__ import annotations

import copy
import json
import sys
import uuid
from typing import Any, Callable, TextIO

from approval_service import ApprovalService
from investigation_service import (
    INVESTIGATION_POLICY_VERSION,
    InvestigationError,
    InvestigationRequest,
    InvestigationService,
    build_evidence_snapshot,
    evaluate_ssh_receipts,
)
from operator_auth import McpCallerBinding, OperatorAuthError, OperatorSessionContext
from remediation_actions import ActionRegistry, RemediationPolicyError
from remediation_planner import RemediationPlanner
from remediation_store import ApprovalError


MCP_PROTOCOL_VERSION = "2024-11-05"

# Arguments that could attempt to hijack server-bound scope, credentials, or raw queries.
FORBIDDEN_CONTEXT_ARGS = frozenset({
    "request_id",
    "operator_id",
    "agent_id",
    "scope",
    "base_url",
    "credentials",
    "password",
    "user",
    "raw_query",
    "dsl",
    "index_pattern",
    "manager_url",
    "wazuh",
    "wazuh_indexer",
    "role",
    "role_version",
})


def _jsonrpc_result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _jsonrpc_error(msg_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _tool_response(payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": bool(is_error),
    }


class SiemMcpServer:
    """MCP server exposing fixed R1 read-only tools and opt-in R2 bounded approval controls."""

    def __init__(
        self,
        service: InvestigationService,
        bound_request: InvestigationRequest,
        *,
        server_name: str = "siem-readonly-mcp",
        server_version: str = "1.0.0",
        dynamic_grants_enabled: bool = False,
        caller_binding: McpCallerBinding | None = None,
        approval_service: ApprovalService | None = None,
        planner: RemediationPlanner | None = None,
        submitter_session: OperatorSessionContext | None = None,
    ):
        self.service = service
        self.bound_request = bound_request
        self.server_name = server_name
        self.server_version = server_version
        self.dynamic_grants_enabled = bool(dynamic_grants_enabled)
        self.caller_binding = caller_binding
        self.approval_service = approval_service
        self.planner = planner
        self.submitter_session = submitter_session
        if self.dynamic_grants_enabled:
            if caller_binding is None or approval_service is None:
                raise ValueError("dynamic_grants_enabled=True requires caller_binding and approval_service")
            if caller_binding.request_id != bound_request.request_id:
                raise ValueError("caller_binding.request_id must match bound_request.request_id")

    def _handle_initialize(self) -> dict[str, Any]:
        info = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": self.dynamic_grants_enabled}},
            "serverInfo": {"name": self.server_name, "version": self.server_version},
            "policy_version": self.bound_request.policy_version or INVESTIGATION_POLICY_VERSION,
            "bound_request_id": self.bound_request.request_id,
            "scope": self.bound_request.scope.to_dict(),
            "dynamic_grants_enabled": self.dynamic_grants_enabled,
        }
        if self.caller_binding is not None:
            info["bound_operator_id"] = self.caller_binding.operator_id
        return info

    def _r2_control_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "list_available_tools",
                "description": "List reviewed read/write catalog entries and committed grants for this request.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "x-siem-catalog": {"version": "1.0.0", "capability": "control", "requires_grant": False},
            },
            {
                "name": "request_tool_access",
                "description": "Request operator approval for an allowlisted read tool within scope (never auto-grants).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool_id": {"type": "string"},
                        "reason": {"type": "string"},
                        "ttl_seconds": {"type": "integer", "minimum": 30, "maximum": 600},
                    },
                    "required": ["tool_id", "reason"],
                    "additionalProperties": False,
                },
                "x-siem-catalog": {"version": "1.0.0", "capability": "control", "requires_grant": False},
            },
            {
                "name": "propose_remediation",
                "description": "Submit an immutable draft remediation plan (awaiting_review only; never confirms or executes).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "expected_inventory_revision": {"type": "string"},
                        "steps": {"type": "array"},
                        "plan_ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 600},
                        "model_confidence": {"type": "number"},
                    },
                    "required": ["expected_inventory_revision", "steps"],
                    "additionalProperties": False,
                },
                "x-siem-catalog": {"version": "1.0.0", "capability": "control", "requires_grant": False},
            },
            {
                "name": "get_request_status",
                "description": "Read current plans, tool access requests, grants, and outbox resume events for this request.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "x-siem-catalog": {"version": "1.0.0", "capability": "control", "requires_grant": False},
            },
        ]

    def _handle_tools_list(self) -> dict[str, Any]:
        tools = []
        for meta in self.service.list_tools():
            tools.append({
                "name": meta["tool_id"],
                "description": meta["description"],
                "inputSchema": meta["inputSchema"],
                "x-siem-catalog": {
                    "version": meta["version"],
                    "capability": meta["capability"],
                    "schema_sha256": meta["schema_sha256"],
                    "handler_sha256": meta["handler_sha256"],
                    "policy_version": meta["policy_version"],
                },
            })
        if self.dynamic_grants_enabled:
            tools.extend(self._r2_control_tools())
            assert self.approval_service is not None
            for action in self.approval_service.registry.list_write_actions():
                tools.append({
                    "name": action["action_id"],
                    "description": action["description"],
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "plan_id": {"type": "string"},
                            "expected_plan_sha256": {"type": "string"},
                        },
                        "required": ["plan_id", "expected_plan_sha256"],
                        "additionalProperties": False,
                    },
                    "x-siem-catalog": {
                        "version": action["version"],
                        "capability": "write_facade",
                        "schema_sha256": action["schema_sha256"],
                        "handler_sha256": action["handler_sha256"],
                        "policy_sha256": action["policy_sha256"],
                    },
                })
        return {"tools": tools}

    def _handle_r2_tool_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        assert self.approval_service is not None and self.caller_binding is not None
        self.caller_binding.verify(now=self.service.now())
        rem_store = self.approval_service.rem_store

        if name == "list_available_tools":
            if arguments:
                raise ApprovalError("invalid_parameters", "list_available_tools takes no arguments", 400)
            return _tool_response({
                "request_id": self.bound_request.request_id,
                "catalog": self.approval_service.registry.unified_catalog(),
                "grants": rem_store.list_tool_grants(request_id=self.bound_request.request_id),
            }, is_error=False)

        if name == "request_tool_access":
            if set(arguments) - {"tool_id", "reason", "ttl_seconds"}:
                raise ApprovalError("invalid_parameters", "Unsupported fields for request_tool_access", 400)
            tool_id = arguments.get("tool_id")
            reason = arguments.get("reason")
            if not isinstance(tool_id, str) or not isinstance(reason, str):
                raise ApprovalError("invalid_parameters", "tool_id and reason must be strings", 400)
            snap = build_evidence_snapshot(self.bound_request)
            refs = [{"receipt_id": r["receipt_id"], "receipt_sha256": r["receipt_sha256"]} for r in snap["receipts"]]
            res = self.approval_service.request_tool_access(
                binding=self.caller_binding,
                tool_id=tool_id,
                scope=self.bound_request.scope.to_dict(),
                reason=reason,
                evidence_refs=refs,
                ttl_seconds=arguments.get("ttl_seconds", 300),
            )
            return _tool_response({"task_status": "awaiting_tool_approval", **res}, is_error=False)

        if name == "propose_remediation":
            if self.planner is None or self.submitter_session is None:
                raise ApprovalError("planner_unavailable", "Planner or submitter session is not configured", 500)
            if set(arguments) - {"expected_inventory_revision", "steps", "plan_ttl_seconds", "model_confidence"}:
                raise ApprovalError("invalid_parameters", "Unsupported fields for propose_remediation", 400)
            snap = build_evidence_snapshot(self.bound_request)
            bundle = self.planner.build_plan(
                request_id=self.bound_request.request_id,
                target_agent_id=self.bound_request.scope.agent_id,
                expected_inventory_revision=arguments.get("expected_inventory_revision"),
                proposed_steps=arguments.get("steps"),
                evidence_snapshot=snap,
                plan_ttl_seconds=arguments.get("plan_ttl_seconds", 600),
                model_confidence=arguments.get("model_confidence"),
            )
            submitted = self.approval_service.submit_plan(bundle, self.submitter_session)
            return _tool_response({
                "status": submitted["status"],
                "plan_id": submitted["plan_id"],
                "plan_sha256": submitted["plan_sha256"],
                "execution_mode": "fake_dry_run",
            }, is_error=False)

        if name == "get_request_status":
            if arguments:
                raise ApprovalError("invalid_parameters", "get_request_status takes no arguments", 400)
            return _tool_response({
                "request_id": self.bound_request.request_id,
                "plans": rem_store.list_plans(request_id=self.bound_request.request_id),
                "tool_access_requests": rem_store.list_tool_access_requests(request_id=self.bound_request.request_id),
                "grants": rem_store.list_tool_grants(request_id=self.bound_request.request_id),
                "outbox": rem_store.list_outbox_events(request_id=self.bound_request.request_id),
            }, is_error=False)

        # Action facade: ONLY accepts approved plan_id + expected_plan_sha256 and returns the single execution.
        if name in self.approval_service.registry._actions:
            if set(arguments) != {"plan_id", "expected_plan_sha256"}:
                raise ApprovalError(
                    "needs_plan",
                    "Action facade requires approved plan_id and expected_plan_sha256 (cannot supply target/TTL/shell)",
                    409,
                )
            plan = rem_store.get_plan(str(arguments["plan_id"]))
            if plan is None or plan["request_id"] != self.bound_request.request_id:
                raise ApprovalError("plan_not_found", "Plan does not exist in this bound request", 404)
            if plan["plan_sha256"] != arguments["expected_plan_sha256"]:
                raise ApprovalError("plan_hash_mismatch", "expected_plan_sha256 mismatch", 409)
            if plan["status"] != "approved" or not plan.get("execution"):
                raise ApprovalError("approval_required", "Plan must pass two-step review and confirm before action facade", 409)
            return _tool_response({
                "plan_id": plan["plan_id"],
                "plan_sha256": plan["plan_sha256"],
                "execution_id": plan["execution"]["execution_id"],
                "execution_status": plan["execution"]["status"],
                "execution_mode": plan["execution"]["execution_mode"],
            }, is_error=False)

        raise ApprovalError("needs_tool_development", f"Unknown tool '{name[:64]}'", 400)

    def _handle_tools_call(self, params: Any) -> tuple[dict[str, Any] | None, tuple[int, str, dict[str, Any] | None] | None]:
        if not isinstance(params, dict):
            return None, (-32602, "Invalid params: expected object", None)
        name = params.get("name")
        if not isinstance(name, str) or not name.strip():
            return None, (-32602, "Invalid params: tool name must be a non-empty string", None)
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return None, (-32602, "Invalid params: arguments must be an object", None)

        hijack_keys = sorted(FORBIDDEN_CONTEXT_ARGS & set(arguments.keys()))
        if hijack_keys:
            payload = {
                "error_code": "scope_violation",
                "message": f"Server-bound context keys cannot be supplied in tool arguments: {', '.join(hijack_keys)}",
                "request_id": self.bound_request.request_id,
                "remaining_queries": self.bound_request.remaining_queries(),
            }
            return _tool_response(payload, is_error=True), None

        if self.dynamic_grants_enabled and (
            name in {"list_available_tools", "request_tool_access", "propose_remediation", "get_request_status"}
            or (self.approval_service is not None and name in self.approval_service.registry._actions)
        ):
            try:
                return self._handle_r2_tool_call(name, arguments), None
            except (ApprovalError, OperatorAuthError, RemediationPolicyError) as exc:
                return _tool_response({
                    "error_code": exc.code,
                    "message": str(exc),
                    "request_id": self.bound_request.request_id,
                }, is_error=True), None

        if self.service.get_tool(name) is None:
            payload = {
                "error_code": "needs_tool_development",
                "catalog_status": "unknown_tool",
                "tool_name": name[:64],
                "message": "Requested capability is not registered in the fixed read-only tool catalog",
                "request_id": self.bound_request.request_id,
                "remaining_queries": self.bound_request.remaining_queries(),
            }
            return _tool_response(payload, is_error=True), None

        clean_arguments = dict(arguments)
        if self.dynamic_grants_enabled and "grant_id" in clean_arguments:
            assert self.approval_service is not None and self.caller_binding is not None
            grant_id = clean_arguments.pop("grant_id")
            if not isinstance(grant_id, str) or not grant_id:
                return _tool_response({"error_code": "invalid_parameters", "message": "Invalid grant_id"}, is_error=True), None
            meta = ActionRegistry().unified_catalog().get(name)
            if meta is None:
                return _tool_response({"error_code": "needs_tool_development", "message": "Unknown tool"}, is_error=True), None
            try:
                self.approval_service.claim_tool_grant_usage(
                    grant_id=grant_id,
                    binding=self.caller_binding,
                    tool_id=name,
                    current_digests={
                        "schema_sha256": meta["schema_sha256"],
                        "handler_sha256": meta["handler_sha256"],
                        "policy_sha256": meta["policy_sha256"],
                    },
                    invocation_id=f"inv-{uuid.uuid4().hex[:16]}",
                )
            except (ApprovalError, OperatorAuthError) as exc:
                return _tool_response({"error_code": exc.code, "message": str(exc)}, is_error=True), None

        try:
            receipt = self.service.execute_tool(self.bound_request, name, clean_arguments)
        except InvestigationError as exc:
            payload = {
                "error_code": exc.code,
                "message": str(exc),
                "request_id": self.bound_request.request_id,
                "remaining_queries": self.bound_request.remaining_queries(),
            }
            return _tool_response(payload, is_error=True), None

        return _tool_response(receipt, is_error=(receipt.get("status") == "error")), None

    def handle_message(self, message: dict[str, Any] | str | bytes) -> dict[str, Any] | None:
        if isinstance(message, (str, bytes)):
            try:
                parsed = json.loads(message)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return _jsonrpc_error(None, -32700, "Parse error")
        else:
            parsed = message

        if not isinstance(parsed, dict) or parsed.get("jsonrpc") != "2.0" or not isinstance(parsed.get("method"), str):
            msg_id = parsed.get("id") if isinstance(parsed, dict) else None
            return _jsonrpc_error(msg_id, -32600, "Invalid Request")

        if "id" not in parsed:
            return None
        msg_id = parsed.get("id")
        method = parsed["method"]

        if method == "initialize":
            return _jsonrpc_result(msg_id, self._handle_initialize())
        if method == "ping":
            return _jsonrpc_result(msg_id, {})
        if method == "tools/list":
            return _jsonrpc_result(msg_id, self._handle_tools_list())
        if method == "tools/call":
            result, err = self._handle_tools_call(parsed.get("params"))
            if err is not None:
                return _jsonrpc_error(msg_id, err[0], err[1], err[2])
            return _jsonrpc_result(msg_id, result or {})
        return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}")


def serve_stdio(
    server: SiemMcpServer,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Line-delimited JSON-RPC 2.0 MCP loop over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    handled = 0
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        reply = server.handle_message(stripped)
        handled += 1
        if reply is not None:
            out_stream.write(json.dumps(reply, ensure_ascii=False) + "\n")
            out_stream.flush()
    return handled


def run_bounded_tool_session(
    mcp_server: SiemMcpServer,
    model_step_fn: Callable[[dict[str, Any]], Any],
    *,
    max_steps: int = 12,
) -> dict[str, Any]:
    """Run a bounded simulated/adapter tool-calling loop over MCP without free-text command parsing."""
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= 100:
        raise InvestigationError("invalid_parameters", "max_steps must be an integer in 1..100")
    init_resp = mcp_server.handle_message({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {}})
    list_resp = mcp_server.handle_message({"jsonrpc": "2.0", "id": "list", "method": "tools/list", "params": {}})
    tools = (list_resp or {}).get("result", {}).get("tools", [])
    req = mcp_server.bound_request

    history: list[dict[str, Any]] = []
    stop_reason = "max_steps_reached"
    model_summary = ""
    steps_taken = 0

    for step_idx in range(1, max_steps + 1):
        if req.cancelled:
            stop_reason = "request_cancelled"
            break
        if req.is_expired(mcp_server.service.now()):
            req.status = "expired"
            stop_reason = "request_expired"
            break
        if req.remaining_queries() <= 0:
            stop_reason = "budget_exhausted"
            break

        steps_taken = step_idx
        decision = model_step_fn({
            "step": step_idx,
            "scope": (init_resp or {}).get("result", {}).get("scope"),
            "tools": copy.deepcopy(tools),
            "remaining_queries": req.remaining_queries(),
            "history": copy.deepcopy(history),
        })

        if not isinstance(decision, dict) or decision.get("action") not in {"tool_call", "finish"}:
            stop_reason = "invalid_model_protocol"
            break

        if decision["action"] == "finish":
            raw_sum = decision.get("summary", "")
            model_summary = str(raw_sum)[:1000] if isinstance(raw_sum, str) else ""
            stop_reason = "model_finished"
            break

        tool_name = decision.get("tool_name")
        arguments = decision.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            stop_reason = "invalid_model_protocol"
            break

        call_resp = mcp_server.handle_message({
            "jsonrpc": "2.0",
            "id": f"call-{step_idx}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        })
        if not call_resp or "error" in call_resp:
            history.append({"step": step_idx, "tool_name": tool_name, "error": (call_resp or {}).get("error")})
            stop_reason = "mcp_protocol_error"
            break

        result = call_resp["result"]
        structured = result.get("structuredContent") or {}
        history.append({
            "step": step_idx,
            "tool_name": tool_name,
            "isError": result.get("isError", False),
            "result": structured,
        })
        err_code = structured.get("error_code")
        if err_code in {"budget_exhausted", "request_expired", "request_cancelled"}:
            stop_reason = str(err_code)
            break

    snapshot = build_evidence_snapshot(req)
    evaluation = evaluate_ssh_receipts(req)
    return {
        "stop_reason": stop_reason,
        "steps": steps_taken,
        "tool_calls_executed": req.queries_used,
        "model_summary_unverified": model_summary,
        "snapshot": snapshot,
        "evaluation": evaluation,
        "history": history,
    }
