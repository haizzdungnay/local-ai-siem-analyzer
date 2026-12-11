"""Simulated unit and integration tests for ai_module/siem_mcp.py (R1.1 / #14)."""
from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone

import pytest

import investigation_service as inv
import reader
import siem_mcp


def _cfg():
    return {
        "wazuh_indexer": {
            "protocol": "https",
            "host": "192.0.2.10",
            "port": 9200,
            "user": "indexer-secret-user",
            "password": "indexer-secret-password",
            "verify_ssl": False,
            "timeout": 30,
        }
    }


def _empty_search(*args, **kwargs):
    return {
        "timed_out": False,
        "terminated_early": False,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
        "aggregations": {"rules": {"buckets": []}},
    }


class _Clock:
    def __init__(self, start: datetime):
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current = self.current + timedelta(seconds=seconds)


def test_mcp_stdio_protocol_notifications_and_forbidden_keys():
    clock = _Clock(datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc))
    service = inv.InvestigationService(_cfg(), now_fn=clock.now)
    req = service.create_request(agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z")
    server = siem_mcp.SiemMcpServer(service, req)

    stdin = io.StringIO(
        "\n".join([
            "{malformed json",
            json.dumps({"jsonrpc": "1.0", "id": 10, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "method": "custom/notify"}),
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 12, "method": "unknown/method", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": "not-an-object"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "block_source_ip_temporary", "arguments": {"source_ip": "203.0.113.50"}}}),
        ])
        + "\n"
    )
    stdout = io.StringIO()
    handled = siem_mcp.serve_stdio(server, stdin=stdin, stdout=stdout)
    assert handled == 9
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 8  # custom/notify has no "id" -> no response

    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["error"]["code"] == -32600
    assert lines[2]["result"] == {}
    assert lines[3]["result"]["bound_request_id"] == req.request_id
    tool_names = [t["name"] for t in lines[4]["result"]["tools"]]
    assert "block_source_ip_temporary" not in tool_names
    assert "request_tool_access" not in tool_names
    assert "query_ssh_failures" in tool_names
    assert lines[5]["error"]["code"] == -32601
    assert lines[6]["error"]["code"] == -32602
    assert lines[7]["result"]["isError"] is True
    assert lines[7]["result"]["structuredContent"]["error_code"] == "needs_tool_development"

    for key in ("request_id", "operator_id", "agent_id", "scope", "raw_query", "dsl"):
        resp = server.handle_message({
            "jsonrpc": "2.0",
            "id": f"hijack-{key}",
            "method": "tools/call",
            "params": {"name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50", key: "tamper"}},
        })
        assert resp["result"]["isError"] is True
        assert resp["result"]["structuredContent"]["error_code"] == "scope_violation"


def test_mcp_bounded_tool_session_workflow_cancel_max_steps_and_budget(monkeypatch):
    clock = _Clock(datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc))
    service = inv.InvestigationService(_cfg(), now_fn=clock.now)
    monkeypatch.setattr(inv, "_indexer_json", _empty_search)

    req = service.create_request(
        agent_id="001",
        start_utc="2026-11-11T12:00:00Z",
        end_utc="2026-12-11T12:00:00Z",
        retention_earliest_utc="2026-11-01T00:00:00Z",
        max_queries=6,
    )
    server = siem_mcp.SiemMcpServer(service, req)

    calls = [
        {"action": "tool_call", "tool_name": "query_ssh_failures", "arguments": {"source_ip": "198.51.100.10", "username": "alice", "start": "2026-12-10T12:00:00Z"}},
        {"action": "tool_call", "tool_name": "query_ssh_successes", "arguments": {"source_ip": "198.51.100.10"}},
        {"action": "tool_call", "tool_name": "query_ssh_successes", "arguments": {"source_ip": "198.51.100.10", "username": "alice", "require_both_ip_and_user": True}},
        {"action": "tool_call", "tool_name": "query_post_login_activity", "arguments": {}},
        {"action": "finish", "summary": "Completed 4 read-only queries."},
    ]
    idx = {"i": 0}

    def model_step(state):
        item = calls[idx["i"]]
        idx["i"] += 1
        return item

    out = siem_mcp.run_bounded_tool_session(server, model_step)
    assert out["stop_reason"] == "model_finished"
    assert out["tool_calls_executed"] == 4
    assert out["evaluation"]["decision"] == "evidence_complete"
    assert len(out["snapshot"]["receipts"]) == 4

    # Free-text output from model is rejected
    req_bad = service.create_request(agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z")
    out_bad = siem_mcp.run_bounded_tool_session(siem_mcp.SiemMcpServer(service, req_bad), lambda s: "query_ssh_failures source_ip=1.2.3.4")
    assert out_bad["stop_reason"] == "invalid_model_protocol"
    assert out_bad["tool_calls_executed"] == 0
    assert out_bad["evaluation"]["decision"] == "abstain_needs_evidence"

    # Invalid max_steps (bool) rejected (L4)
    with pytest.raises(inv.InvestigationError) as exc_ms:
        siem_mcp.run_bounded_tool_session(siem_mcp.SiemMcpServer(service, req_bad), lambda s: {"action": "finish"}, max_steps=True)
    assert exc_ms.value.code == "invalid_parameters"

    # Cancellation mid-session stops loop
    req_can = service.create_request(agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z")

    def cancel_step(state):
        req_can.cancel()
        return {"action": "tool_call", "tool_name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50"}}

    out_can = siem_mcp.run_bounded_tool_session(siem_mcp.SiemMcpServer(service, req_can), cancel_step)
    assert out_can["stop_reason"] == "request_cancelled"
    assert out_can["tool_calls_executed"] == 0

    # max_steps_reached stops loop
    req_ms = service.create_request(agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z", max_queries=6)
    out_ms = siem_mcp.run_bounded_tool_session(
        siem_mcp.SiemMcpServer(service, req_ms),
        lambda s: {"action": "tool_call", "tool_name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50"}},
        max_steps=2,
    )
    assert out_ms["stop_reason"] == "max_steps_reached"
    assert out_ms["tool_calls_executed"] == 2

    # Budget limit stops loop cleanly
    req_lim = service.create_request(
        agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z", max_queries=2
    )
    out_lim = siem_mcp.run_bounded_tool_session(
        siem_mcp.SiemMcpServer(service, req_lim),
        lambda s: {"action": "tool_call", "tool_name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50"}},
    )
    assert out_lim["stop_reason"] == "budget_exhausted"
    assert out_lim["tool_calls_executed"] == 2


def test_mcp_upstream_error_scrubbed_and_session_expiry(monkeypatch):
    clock = _Clock(datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc))
    service = inv.InvestigationService(_cfg(), now_fn=clock.now)
    req = service.create_request(
        agent_id="001", start_utc="2026-12-10T00:00:00Z", end_utc="2026-12-11T00:00:00Z", ttl_seconds=60
    )
    server = siem_mcp.SiemMcpServer(service, req)

    def fail_indexer(*args, **kwargs):
        raise reader.IndexerSearchError("failed connecting to 192.0.2.10 with indexer-secret-password")

    monkeypatch.setattr(inv, "_indexer_json", fail_indexer)
    err_resp = server.handle_message({
        "jsonrpc": "2.0",
        "id": "err-1",
        "method": "tools/call",
        "params": {"name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50"}},
    })
    assert err_resp["result"]["isError"] is True
    sc = err_resp["result"]["structuredContent"]
    assert sc["status"] == "error"
    assert "192.0.2.10" not in sc["error"]["message"]
    assert "indexer-secret-password" not in sc["error"]["message"]

    clock.advance(61)
    out_exp = siem_mcp.run_bounded_tool_session(
        server,
        lambda s: {"action": "tool_call", "tool_name": "query_ssh_failures", "arguments": {"source_ip": "203.0.113.50"}},
    )
    assert out_exp["stop_reason"] == "request_expired"
    assert out_exp["evaluation"]["decision"] == "abstain_needs_evidence"
