"""Simulated integration tests for R1.2 (#15): window playbook + read-only investigation evidence."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import analysis_service
import dashboard_reports
import dashboard_worker
import investigation_service
import llm
import window_investigation
from dashboard_store import DashboardStore


def _cfg(tmp_path, *, enabled=True, retention_days=30, pilot_rules=None):
    return {
        "wazuh_indexer": {
            "host": "192.0.2.10",
            "port": 9200,
            "protocol": "https",
            "user": "admin",
            "password": "CHANGE_ME",
            "verify_ssl": False,
            "timeout": 15,
        },
        "ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
        "extractor": {"fields": []},
        "rag": {"enabled": False, "data_dir": str(tmp_path)},
        "dashboard": {"min_output_tokens": 512, "max_groups_in_prompt": 10},
        "playbooks": {"enabled": True},
        "investigation": {
            "enabled": enabled,
            "pilot_rules": list(pilot_rules or ["5715", "5760"]),
            "max_targets_per_window": 2,
            "max_queries_per_target": 4,
            "per_query_timeout_seconds": 10,
            "retention_days": retention_days,
        },
    }


def _ssh_hit(rule_id, level, *, agent_id="001", agent_name="victim-ubuntu", srcip="203.0.113.50",
             dstuser="alice", srcuser="", log="sshd[1]: event", ts="2026-12-10T10:00:00Z"):
    source = {
        "timestamp": ts,
        "rule": {"id": str(rule_id), "level": level, "description": f"SSH rule {rule_id}"},
        "agent": {"name": agent_name, **({"id": agent_id} if agent_id else {})},
        "data": {
            **({"srcip": srcip} if srcip else {}),
            **({"dstuser": dstuser} if dstuser else {}),
            **({"srcuser": srcuser} if srcuser else {}),
        },
        "full_log": log,
    }
    return {"_index": "wazuh-alerts-2026.12.10", "_id": f"id-{rule_id}-{ts}", "_source": source}


def _search_body(hits=None, total=None, *, timed_out=False):
    items = list(hits or [])
    total_val = len(items) if total is None else total
    return {
        "timed_out": timed_out,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {
            "total": {"value": total_val, "relation": "eq"},
            "hits": items,
        },
    }


def _valid_window_json(language="vi"):
    return json.dumps({
        "summary": "Da tong hop su kien SSH trong cua so." if language == "vi" else "Summarized SSH window activity.",
        "key_findings": ["Phat hien su kien xac thuc SSH co bang chung kem receipt." if language == "vi" else "Observed SSH authentication evidence with receipts."],
        "severity": "medium",
        "mitre": [],
        "confidence": 82,
        "next_steps": ["Kiem tra lich su dang nhap." if language == "vi" else "Review login history."],
        "response_language": language,
        "assessment_basis": {
            "observed_facts": ["Co receipt tu Indexer." if language == "vi" else "Indexer receipts recorded."],
            "inferences": ["Can doi chieu ngu canh ngoai alert." if language == "vi" else "External context requires verification."],
            "uncertainties": ["Tin hieu chua xac minh giu nguyen trang thai." if language == "vi" else "Unverified signals stay unverified."],
            "limitations": ["Chi doc tu Indexer gia lap." if language == "vi" else "Read-only mocked Indexer."],
        },
    })


def _stub_ollama(monkeypatch, captured_prompts, language="vi"):
    monkeypatch.setattr(analysis_service, "analyze_window", llm.analyze_window)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *_: 16384)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *_: True)
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 16384})

    def chat(_base_url, _timeout, **req):
        captured_prompts.append(req["messages"][1]["content"])
        return {
            "model": "qwen2.5:7b",
            "done_reason": "stop",
            "prompt_eval_count": 320,
            "eval_count": 64,
            "message": {"content": _valid_window_json(language)},
        }

    monkeypatch.setattr(llm, "_ollama_window_chat", chat)


def test_window_investigation_full_mode_attaches_receipts_without_leaking_raw_logs(monkeypatch, tmp_path):
    dsl_queries = []

    def fake_indexer(_req_fn, _cfg, path, **kwargs):
        dsl = kwargs.get("json") or {}
        dsl_queries.append((path, dsl))
        body_json = json.dumps(dsl)
        query_json = json.dumps(dsl.get("query") or {})
        if "550" in body_json and "5901" in body_json:
            # Post-login FIM alert has no data.dstuser/data.srcuser; query filter must not require username.
            assert "data.dstuser" not in query_json and "data.srcuser" not in query_json
            return _search_body([
                _ssh_hit("550", 7, srcip="", dstuser="", log="SECRET_RAW_INDEXER_RECORD_DO_NOT_LEAK fim /tmp/x")
            ])
        if "5710" in body_json:
            return _search_body([
                _ssh_hit("5710", 5, log="SECRET_RAW_INDEXER_RECORD_DO_NOT_LEAK prior fail")
            ])
        return _search_body([])

    monkeypatch.setattr(investigation_service, "_indexer_json", fake_indexer)
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="en")

    hits = [
        _ssh_hit("5715", 5, log="sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2"),
        _ssh_hit("5760", 10, log="sshd[12]: Failed password for root from 203.0.113.50 port 2223 ssh2", dstuser="root"),
        _ssh_hit("5402", 3, log="sudo: alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", srcip="", dstuser="root", srcuser="alice"),
        _ssh_hit("999999", 3, log="unrelated no-match rule", srcip="", dstuser=""),
    ]
    agg = analysis_service.aggregate_alerts(hits)
    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True, retention_days=30)).analyze_aggregate(
        agg, "qwen2.5:7b", language="en",
    )

    inv_res = out["analysis"]["investigation_evidence"]
    inv_prov = out["provenance"]["investigation"]
    assert inv_res["status"] == "complete"
    assert inv_res["target_count"] == 2
    assert inv_res["receipt_count"] == 8  # 4 bounded queries per target (5715, 5760)
    assert inv_res["unanswered_count"] == 0
    assert inv_prov["receipt_count"] == 8
    assert out["provenance"]["investigation_prompt_chars"] > 0

    for finding in out["analysis"]["playbooks"]:
        assert finding["branch_verified"] is False
        if finding["rule_id"] in {"5715", "5760"}:
            assert finding["investigation_evidence"]["decision"] == "evidence_complete"
            assert finding["investigation_evidence"]["unanswered_signals"] == []
            assert "decision=evidence_complete" in finding["investigation_evidence"]["summary_text"]
        else:
            assert "investigation_evidence" not in finding

    serialized = json.dumps({"prompts": prompts, "out": out}, ensure_ascii=False)
    assert "SECRET_RAW_INDEXER_RECORD_DO_NOT_LEAK" not in serialized
    assert inv_res["targets"][0]["receipt_ids"][0] in prompts[0]


def test_window_investigation_partial_or_missing_retention_abstains_and_marks_partial(monkeypatch, tmp_path):
    def fake_indexer_timeout(_req_fn, _cfg, _path, **_kwargs):
        return _search_body([], timed_out=True)

    monkeypatch.setattr(investigation_service, "_indexer_json", fake_indexer_timeout)
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="vi")

    hits = [
        _ssh_hit("5715", 5, log="sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2"),
    ]
    agg = analysis_service.aggregate_alerts(hits)
    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True, retention_days=None)).analyze_aggregate(
        agg, "qwen2.5:7b", language="vi",
    )

    inv_res = out["analysis"]["investigation_evidence"]
    assert out["partial"] is True
    assert inv_res["status"] == "error"
    assert inv_res["targets"][0]["decision"] == "abstain_needs_evidence"
    assert len(inv_res["targets"][0]["unanswered_signals"]) == 4
    assert "quyet_dinh=abstain_needs_evidence" in inv_res["targets"][0]["summary_text"]
    assert all(f["branch_verified"] is False for f in out["analysis"]["playbooks"])


def test_window_investigation_aggregate_only_without_agent_id_stays_unanswered(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: called.append(1))
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="en")

    # Missing agent.id (only agent.name provided) & no full_log (aggregate-only semantics)
    hit = _ssh_hit("5760", 10, agent_id="", agent_name="victim-ubuntu", log="")
    agg = analysis_service.aggregate_alerts([hit])
    agg["groups"][0]["playbook_samples"] = []

    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True, retention_days=30)).analyze_aggregate(
        agg, "qwen2.5:7b", language="en",
    )
    assert called == []  # Never queries Indexer with guessed agent.name
    inv_target = out["analysis"]["investigation_evidence"]["targets"][0]
    assert inv_target["agent_id"] == ""
    assert inv_target["overall_status"] == "unanswered"
    assert inv_target["decision"] == "abstain_needs_evidence"
    assert "missing_required_fields:agent_id" in inv_target["missing_evidence_reasons"]
    assert out["partial"] is True


def test_window_investigation_disabled_or_no_match_leaves_baseline_untouched(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: called.append(1))
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="vi")

    ssh_hits = [_ssh_hit("5715", 5, log="sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2")]
    ssh_agg = analysis_service.aggregate_alerts(ssh_hits)
    out_disabled = analysis_service.AnalysisService(_cfg(tmp_path, enabled=False)).analyze_aggregate(
        ssh_agg, "qwen2.5:7b", language="vi",
    )
    assert called == []
    assert "investigation_evidence" not in out_disabled["analysis"]
    assert "investigation" not in out_disabled["provenance"]

    no_match_agg = analysis_service.aggregate_alerts([_ssh_hit("999999", 3, log="unrelated")])
    out_nomatch = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True)).analyze_aggregate(
        no_match_agg, "qwen2.5:7b", language="vi",
    )
    assert called == []
    assert "investigation_evidence" not in out_nomatch["analysis"]
    assert "investigation" not in out_nomatch["provenance"]


def test_window_investigation_prompt_budget_clipping_and_stage3_drop(monkeypatch, tmp_path):
    target_a = {
        "rule_id": "5715", "group_key": "g1", "agent_id": "001", "request_id": "req-1",
        "snapshot_sha256": "a" * 64, "overall_status": "complete", "decision": "evidence_complete",
        "receipt_ids": ["rcpt-1"], "signals": {}, "missing_evidence_reasons": [],
    }
    target_b = {**target_a, "rule_id": "5760", "group_key": "g2", "request_id": "req-2"}
    bundle = window_investigation.build_window_investigation_bundle([target_a, target_b], language="en")
    text, truncated = window_investigation.format_investigation_evidence_for_llm(bundle, max_chars=260)
    assert truncated is True and len(text) <= 260

    # Caller-supplied verified InvestigationRequest triggers fit_prompt dropping inv_block under tight num_ctx
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: _search_body([]))
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="en")
    svc_cfg = _cfg(tmp_path, enabled=False)
    inv_svc = investigation_service.InvestigationService(
        svc_cfg, now_fn=lambda: datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc),
    )
    req = inv_svc.create_request(
        agent_id="001",
        start_utc="2026-11-10T10:00:00Z",
        end_utc="2026-12-10T10:00:00Z",
        allowed_source_ips=["203.0.113.50"],
        allowed_usernames=["alice"],
        retention_earliest_utc="2026-11-01T00:00:00Z",
    )
    inv_svc.execute_tool(req, "query_ssh_failures", {"start": "2026-12-09T10:00:00Z", "end": "2026-12-10T10:00:00Z", "source_ip": "203.0.113.50", "username": "alice"})

    hits = [_ssh_hit("5715", 5, log="sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2" + (" x" * 200))]
    agg = analysis_service.aggregate_alerts(hits)
    # Tight budget where only dropping active_inv_block meets target output tokens
    real_budget = llm._window_context_budget

    def tight_budget(system_prompt, user_msg, options, schema=None):
        res = real_budget(system_prompt, user_msg, options, schema)
        if "Read-only investigation evidence" in user_msg:
            return {**res, "num_predict": 100, "output_limit": 100, "estimated_prompt_count": res["context_limit"] - 100}
        return {**res, "num_predict": 3000, "output_limit": 3000}

    monkeypatch.setattr(llm, "_window_context_budget", tight_budget)
    out = analysis_service.AnalysisService(svc_cfg).analyze_aggregate(
        agg, "qwen2.5:7b", language="en", investigation_evidence={"request": req, "rule_id": "5715", "group_key": agg["groups"][0]["group_key"]},
    )
    assert out["provenance"]["investigation"]["prompt_chars"] == 0
    assert out["provenance"]["investigation"]["prompt_truncated"] is True

    # Tampered receipt submitted via investigation_evidence fails verification cleanly
    tampered_receipts = [dict(req.receipts[0], receipt_id="rcpt-forged")]
    with pytest.raises(investigation_service.InvestigationError) as exc_info:
        window_investigation.normalize_supplied_investigation_evidence(
            {"request": req, "receipts": tampered_receipts, "rule_id": "5715"},
        )
    assert exc_info.value.code == "receipt_mismatch"


def test_worker_warning_and_sanitized_reports_for_investigation(monkeypatch, tmp_path):
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: _search_body([], timed_out=True))
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="vi")

    cfg = _cfg(tmp_path, enabled=True, retention_days=None)
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job(
        "manual_window", "2026-12-10T09:50:00.000Z", "2026-12-10T10:10:00.000Z",
        "qwen2.5:7b", "dashboard-v3",
    )
    hits = [
        _ssh_hit("5715", 5, log="SECRET_ALERT_LOG sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2"),
    ]
    monkeypatch.setattr(
        dashboard_worker, "fetch_alerts_range",
        lambda *args, **kwargs: {"total": len(hits), "alerts": hits},
    )
    runtime = dashboard_worker.DashboardRuntime(store, cfg, analysis_service.AnalysisService(cfg))
    job = store.claim_next_job()
    runtime._run_job(job)

    detail = store.get_job_detail(job_id)
    assert detail["status"] == "partial"
    window_res = next(r for r in detail["results"] if r["scope_key"] == "window")
    assert "investigation_evidence_incomplete" in window_res["warnings"]

    v1 = dashboard_reports._job_report(detail, schema="v1")
    v2 = dashboard_reports._job_report(detail, schema="v2")
    assert v1["metrics"]["window_analysis"]["investigation"]["status"] == "error"
    assert v1["metrics"]["window_analysis"]["playbooks"][0]["rule_id"] == "5715"
    assert v2["audit"]["investigation"]["status"] == "error"
    assert v2["audit"]["playbooks"][0]["rule_id"] == "5715"
    assert "SECRET_ALERT_LOG" not in json.dumps(v1)
    assert "SECRET_ALERT_LOG" not in json.dumps(v2)


@pytest.mark.parametrize(("srcip", "dstuser"), [("", "root"), ("203.0.113.50", ""), ("", "")])
def test_window_investigation_target_without_source_ip_or_username_does_not_fail_job(
    monkeypatch, tmp_path, srcip, dstuser,
):
    """#65 L7: a pilot target lacking srcip/username must not crash the whole window analysis.

    Seen in manual test GM-10: a scheduled window failed with
    ``InvestigationError: allowed_source_ips must be a sequence of IPv4 strings`` and the
    schedule stopped advancing until the operator retried or skipped the window.
    """
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: _search_body([]))
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="en")

    hit = _ssh_hit("5760", 10, srcip=srcip, dstuser=dstuser,
                   log="sshd[12]: Failed password for root port 2223 ssh2")
    agg = analysis_service.aggregate_alerts([hit])
    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True, retention_days=30)).analyze_aggregate(
        agg, "qwen2.5:7b", language="en",
    )

    inv = out["analysis"]["investigation_evidence"]
    assert inv["target_count"] == 1
    target = inv["targets"][0]
    assert target["agent_id"] == "001"
    assert target["receipt_ids"], "queries that do not need srcip/username still run"
    assert any("missing_source_ip_or_username" in reason for reason in target["missing_evidence_reasons"])


def test_window_investigation_scope_error_becomes_unanswered_target(monkeypatch, tmp_path):
    """Defense in depth (#65 L7): any InvestigationError while opening a target's scope
    is recorded on that target instead of failing the job."""
    monkeypatch.setattr(investigation_service, "_indexer_json", lambda *a, **k: _search_body([]))

    def broken_create_request(self, **kwargs):
        raise investigation_service.InvestigationError("scope_violation", "boom")

    monkeypatch.setattr(investigation_service.InvestigationService, "create_request", broken_create_request)
    prompts = []
    _stub_ollama(monkeypatch, prompts, language="en")

    agg = analysis_service.aggregate_alerts([_ssh_hit("5760", 10, dstuser="root")])
    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=True, retention_days=30)).analyze_aggregate(
        agg, "qwen2.5:7b", language="en",
    )

    target = out["analysis"]["investigation_evidence"]["targets"][0]
    assert target["overall_status"] == "unanswered"
    assert target["decision"] == "abstain_needs_evidence"
    assert "scope_violation" in target["missing_evidence_reasons"]


def _target(rule_id, group_key, request_id):
    return {
        "rule_id": rule_id,
        "group_key": group_key,
        "request_id": request_id,
        "snapshot_sha256": "0" * 64,
        "overall_status": "complete",
        "decision": "evidence_complete",
        "evidence_origin": "code_evaluated_from_receipts",
        "receipt_ids": [f"rcpt-{request_id}"],
        "unanswered_signals": [],
        "missing_evidence_reasons": [],
        "signals": {"Q_prior_failures_24h": {"answer": "yes", "reason": "positive_hits_observed"}},
        "summary_text": f"rule {rule_id}: complete",
    }


def test_evidence_is_not_attached_to_an_uninvestigated_group_of_the_same_rule():
    """#65 L13 (INV-06, job #55): three 5715/5760 groups, budget 2 targets. The 5715 group from a
    second source IP was not investigated but showed the other 5715 group's receipts."""
    bundle = {"targets": [
        _target("5760", "g-5760-kali", "req-5760"),
        _target("5715", "g-5715-kali", "req-5715"),
    ]}
    findings = [
        {"rule_id": "5760", "group_key": "g-5760-kali"},
        {"rule_id": "5715", "group_key": "g-5715-kali"},
        {"rule_id": "5715", "group_key": "g-5715-other-ip"},
        {"rule_id": "5501", "group_key": "g-5501"},
    ]

    window_investigation.attach_investigation_to_findings(findings, bundle)

    assert findings[0]["investigation_evidence"]["request_id"] == "req-5760"
    assert findings[1]["investigation_evidence"]["request_id"] == "req-5715"
    assert "investigation_evidence" not in findings[2], "group outside the target budget must stay uninvestigated"
    assert "investigation_evidence" not in findings[3]


def test_rule_fallback_only_for_findings_without_group_key_and_a_single_target():
    bundle = {"targets": [_target("5715", "g-a", "req-a"), _target("5715", "g-b", "req-b"),
                          _target("5760", "g-c", "req-c")]}
    findings = [{"rule_id": "5715"}, {"rule_id": "5760"}]

    window_investigation.attach_investigation_to_findings(findings, bundle)

    assert "investigation_evidence" not in findings[0], "ambiguous: two 5715 targets"
    assert findings[1]["investigation_evidence"]["request_id"] == "req-c"
