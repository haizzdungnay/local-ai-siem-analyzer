"""Stdio & in-process MCP adapter for read-only SIEM investigation tools (R1.1 / #14)."""
from __future__ import annotations

import copy
import json
import sys
from typing import Any, Callable, TextIO

from investigation_service import (
    INVESTIGATION_POLICY_VERSION,
    InvestigationError,
    InvestigationRequest,
    InvestigationService,
    build_evidence_snapshot,
    evaluate_ssh_receipts,
)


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
    """MCP server exposing only fixed read-only investigation tools bound to one request."""

    def __init__(
        self,
        service: InvestigationService,
        bound_request: InvestigationRequest,
        *,
        server_name: str = "siem-readonly-mcp",
        server_version: str = "1.0.0",
    ):
        self.service = service
        self.bound_request = bound_request
        self.server_name = server_name
        self.server_version = server_version

    def _handle_initialize(self) -> dict[str, Any]:
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self.server_name, "version": self.server_version},
            "policy_version": self.bound_request.policy_version or INVESTIGATION_POLICY_VERSION,
            "bound_request_id": self.bound_request.request_id,
            "scope": self.bound_request.scope.to_dict(),
        }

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
        return {"tools": tools}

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

        try:
            receipt = self.service.execute_tool(self.bound_request, name, arguments)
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
