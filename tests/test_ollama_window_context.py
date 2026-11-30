import json
from types import SimpleNamespace

import pytest

import analysis_service
from cloud_context import analyze_cloud_window
import dashboard
import dashboard_reports
import dashboard_worker
import llm
import rag
from dashboard_store import DashboardStore


@pytest.mark.parametrize(
    "case, num_ctx, max_tokens, done_reason, prompt_count, generated_count, context_status, job_status",
    [
        ("valid", 4096, 64, "stop", 2500, 64, "within_estimate", "succeeded"),
        ("blocked_chain", 1024, 4096, "stop", 2500, 80, "blocked", "partial"),
        ("blocked_rag_error", 1024, 4096, "stop", 2500, 80, "blocked", "partial"),
        ("truncated_chain", 4096, 64, "length", 2500, 65, "output_truncated", "partial"),
        ("truncated_no_usage", 4096, 64, "length", None, None, "output_truncated", "partial"),
        ("whitespace", 8192, 4096, "stop", 1500, 80, "within_estimate", "succeeded"),
        ("input_limit", 4096, 4096, "stop", 4050, 80, "input_over_budget", "partial"),
        ("output_limit", 4096, 64, "stop", 2500, 65, "output_over_budget", "partial"),
        ("missing_input", 4096, 4096, "stop", None, 80, "unverified", "partial"),
        ("missing_output", 4096, 4096, "stop", 2500, None, "unverified", "partial"),
        ("invalid_input", 4096, 4096, "stop", 2**63, 80, "unverified", "partial"),
        ("invalid_output", 4096, 4096, "stop", 2500, 80.5, "unverified", "partial"),
        ("empty_chain", 4096, 4096, "stop", 2500, 80, "within_estimate", "succeeded"),
    ],
)
def test_window_context_and_timings_reach_job_and_exports(
    tmp_path, monkeypatch, case, num_ctx, max_tokens, done_reason, prompt_count, generated_count,
    context_status, job_status,
):
    raw_log = "raw evidence visible only inside the model request"
    rag_text = "private corpus text visible only inside the model request"
    analyst_focus = "Focus on the investigative context of these grouped events."
    padding = " " * (12_000 if case == "whitespace" else 1)
    hit = {
        "_index": "wazuh-alerts-test", "_id": "synthetic-event",
        "_source": {
            "timestamp": "2026-11-30T10:00:00Z", "full_log": raw_log,
            "rule": {"id": "5503", "level": 5, "description": f"PAM{padding}message"},
        },
    }
    monkeypatch.setattr(
        dashboard_worker, "fetch_alerts_range",
        lambda *args, **kwargs: {"total": 2, "alerts": [hit, {**hit, "_id": "synthetic-event-2"}]},
    )
    monkeypatch.setattr(
        dashboard_worker, "fetch_alerts_window", lambda *args, **kwargs: {"total": 1, "alerts": [hit]},
    )
    chain_lookups = []

    def fetch_active_source_ips(*args, **kwargs):
        chain_lookups.append(True)
        return [] if case == "empty_chain" else [{"ip": "192.0.2.10", "count": 1}]

    monkeypatch.setattr(dashboard_worker, "fetch_active_source_ips", fetch_active_source_ips)

    class Collection:
        def get(self, **kwargs):
            return {"documents": [rag_text], "metadatas": [{"rule_id": "5503", "source": "wazuh_rule"}]}

        def query(self, **kwargs):
            return {"documents": [[]], "metadatas": [[]], "distances": [[]]}

    kb = rag.RuleRAG.__new__(rag.RuleRAG)
    kb._generation = {"embedding_model_digest": "synthetic"}, Collection()
    kb.relevance_threshold = rag.DEFAULT_RELEVANCE_THRESHOLD
    monkeypatch.setattr(kb, "_require_embedding_identity", lambda digest: None)
    def embed(text):
        if case == "blocked_rag_error":
            raise TimeoutError("synthetic embedding timeout")
        return [1.0]

    monkeypatch.setattr(kb, "_embed", embed)

    requests = []

    class Client:
        def __init__(self, **kwargs):
            pass

        def chat(self, **kwargs):
            requests.append(kwargs)
            payload = {
                "summary": "Authentication alerts were observed.", "severity": "low",
                "mitre": [], "confidence": 65, "next_steps": ["Review the alerts."],
                "response_language": "en", "assessment_basis": {
                    "observed_facts": ["Authentication events were supplied."],
                    "inferences": ["The source may matter."], "uncertainties": ["No outcome was supplied."],
                    "limitations": ["A single window was used."],
                },
            }
            if kwargs["format"] is llm.IP_PROFILE_OUTPUT_SCHEMA:
                payload.update(summary="Secondary source profile.", severity="medium", intent="Unknown",
                               kill_chain_stages=["One alert from this source."], targeted_assets=[])
                return {"model": "synthetic-chain-model", "done_reason": "stop",
                        "message": {"content": json.dumps(payload)}}
            payload["key_findings"] = ["PAM alerts were grouped."]
            return {
                "model": "qwen2.5:7b", "done_reason": done_reason,
                "prompt_eval_count": prompt_count, "eval_count": generated_count,
                "load_duration": 12_500_000, "prompt_eval_duration": 20_000_000, "eval_duration": 29_000_000,
                "message": {"content": json.dumps(payload)},
            }

    monkeypatch.setattr(llm.ollama_sdk, "Client", Client)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_window_chat", lambda *_args, **kwargs: Client().chat(**kwargs))
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **kwargs: {"num_ctx": 8192})
    cfg = {"ollama": {"base_url": "http://localhost:11434"}, "rag": {"enabled": True}}
    service = analysis_service.AnalysisService(cfg)
    service.rag = kb
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job(
        "manual_window", "2026-11-30T09:50:00Z", "2026-11-30T10:10:00Z", "qwen2.5:7b",
        analysis_service.ANALYSIS_VERSION, language="en",
        attack_chain=case in {"blocked_chain", "truncated_chain", "empty_chain"},
        llm_parameters={"num_ctx": num_ctx, "max_tokens": max_tokens, "system_prompt": analyst_focus},
    )
    runtime = dashboard_worker.DashboardRuntime(store, cfg, service)
    runtime._run_job(store.claim_next_job())
    job = store.get_job_detail(job_id)
    assert job["status"] == job_status, job["error"]
    row, *extra_rows = job["results"]
    assert row["scope_key"] == "window"
    assert [extra["scope_key"] for extra in extra_rows] == (["attack_chain"] if case == "truncated_chain" else [])
    assert chain_lookups == ([True] if case in {"truncated_chain", "empty_chain"} else [])
    if extra_rows:
        assert extra_rows[0]["result"]["summary"] == "Secondary source profile."
    audit = row["provenance"]
    budget = audit["context_budget"]
    timings = audit["timings_ms"]
    assert budget["status"] == context_status
    assert budget["num_ctx"] == num_ctx
    assert budget["prompt_chars"] > 0 and budget["schema_chars"] > 0
    submitted = int(context_status != "blocked")
    assert budget["submitted_groups"] == submitted
    assert budget["context_truncated"] is (context_status == "output_truncated")
    assert budget["prompt_count_below_estimate"] is (case == "whitespace")
    if case == "invalid_input":
        assert budget["prompt_eval_count"] is None and "prompt_eval_count" not in audit
    if case == "invalid_output":
        assert budget["eval_count"] is None and "eval_count" not in audit
    assert audit["context_near_limit"] is (context_status == "input_over_budget")
    assert audit["rag"]["queries"][0]["timings_ms"].keys() == {"embedding", "chroma"}
    assert audit["rag"]["query_count"] == 1
    assert audit["rag"]["submitted_chunks"] == submitted
    for stage in ("indexer", "aggregate", "rag", "rag_embedding", "rag_chroma", "prompt", "job_run", "queue_wait"):
        assert timings[stage] >= 0
    assert timings["end_to_end"] == round(timings["job_run"] + timings["queue_wait"], 3)
    if context_status == "blocked":
        assert requests == [] and timings["model"] is None
        assert row["result"]["severity"] == "unknown"
    else:
        assert len(requests) == (2 if case == "truncated_chain" else 1)
        request = requests[0]
        assert raw_log in request["messages"][1]["content"]
        assert rag_text in request["messages"][1]["content"]
        assert analyst_focus in request["messages"][0]["content"]
        assert request["options"]["num_ctx"] == num_ctx
        assert request["options"]["num_predict"] == budget["num_predict"]
        assert budget["num_predict"] == min(max_tokens, num_ctx - budget["estimated_prompt_count"])
        assert budget["estimated_prompt_count"] + budget["num_predict"] <= num_ctx
        assert timings["model"] >= 0 and timings["ollama_load"] == 12.5
        assert row["result"]["severity"] == "low"
    if context_status != "within_estimate":
        assert f"ollama_context_{context_status}" in row["warnings"]
    if case == "whitespace":
        assert f"PAM{padding}message" in request["messages"][1]["content"]
        assert "ollama_context_suspected_input_truncation" in row["warnings"]
    if case == "blocked_rag_error":
        assert audit["rag"]["status"] == "not_submitted"
        assert audit["rag"]["retrieval_status"] == "partial"
        assert "rag_context_incomplete" in row["warnings"]
    if case == "empty_chain":
        assert any("Attack chain:" in warning for warning in row["warnings"])
    for schema in ("v1", "v2"):
        report = dashboard_reports._job_report(job, schema)
        assert report["job"]["status"] == job_status
        assert report["analysis"]["summary"] == (row["result"]["summary"] if submitted else "")
        assert report["coverage"] == row["coverage"]
        assert report["warnings"] == row["warnings"]
        model = report["model_call"] if schema == "v1" else report["audit"]["model"]
        assert model["evidence_status"] == ("recorded" if submitted else "not_called_context_budget")
        assert model["response_model"] == audit["response_model"]
        assert model["response_content_sha256"] == audit["response_content_sha256"]
        exported = report["metrics"]["window_analysis"]
        assert exported["timings_ms"] == timings
        assert exported["context_budget"] == budget
        assert exported["rag"]["submitted_chunks"] == submitted
        for marker in (raw_log, rag_text, analyst_focus):
            assert marker not in json.dumps(report)
            assert marker not in json.dumps(audit)


def test_ollama_native_guard_handles_context_rejection(monkeypatch):
    def post(url, *, json, timeout, allow_redirects):
        assert url.endswith("/api/chat") and not allow_redirects
        assert json["truncate"] is json["shift"] is json["think"] is False
        error = '{"error":{"type":"exceed_context_size_error","message":"synthetic raw provider detail"}}'
        return SimpleNamespace(status_code=400, json=lambda: {"error": error})

    monkeypatch.setattr(llm.requests, "post", post)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace(
        show=lambda _: {"modelinfo": {"general.architecture": "qwen2", "qwen2.context_length": 4096}},
    ))
    result, audit = llm.analyze_window("Synthetic window", language="en", include_provenance=True)
    assert result["severity"] == "unknown"
    assert audit["context_budget"]["num_ctx"] == 4096
    assert audit["context_budget"]["status"] == "input_over_budget"
    assert "synthetic raw provider detail" not in json.dumps(audit)


def test_pentest_candidate_stays_out_of_dashboard_selection():
    configured = ["qwen2.5:7b", "qwen35-pentest:latest", "qwen35-pentest-gpu:latest",
                  "hf.co/HRB25/qwen35-9b-pentest-v5:Q4_K_M"]
    assert dashboard._allowed_models({"dashboard": {"allowed_models": configured}}) == {"qwen2.5:7b"}


def test_window_trims_low_priority_groups_before_reference_chunks(monkeypatch):
    hits = [
        {"_source": {"rule": {"id": str(rule), "level": level, "description": label},
                     "full_log": label * 300}}
        for rule, level, label in ((101, 12, "HIGHEST"), (102, 7, "MIDDLE"), (103, 1, "LOWEST"))
    ]
    refs = [
        {"source": "wazuh_rule", "reference_id": ident, "document_id": ident, "text": marker * 180}
        for ident, marker in (("101", "FIRST-REF "), ("102", "SECOND-REF "))
    ]
    calls = []

    def chat(*args, **kwargs):
        calls.append(kwargs)
        return {"done_reason": "stop", "prompt_eval_count": 1300, "eval_count": 50,
                "message": {"content": "{}"}}

    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_window_chat", chat)
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 4096})
    service = analysis_service.AnalysisService({
        "ollama": {"base_url": "http://localhost:11434"}, "rag": {"enabled": True},
    })
    service.rag = SimpleNamespace(query=lambda *_, **__: (refs, {"status": "used"}))
    result = service.analyze_aggregate(analysis_service.aggregate_alerts(hits), "qwen2.5:7b", "en")
    budget = result["provenance"]["context_budget"]
    assert budget["submitted_groups"] == 1 and budget["dropped_groups_for_budget"] == 2
    assert budget["dropped_rag_chunks_for_budget"] == 1
    prompt = calls[0]["messages"][1]["content"]
    assert "HIGHEST" in prompt and "FIRST-REF" in prompt
    assert all(text not in prompt for text in ("MIDDLE", "LOWEST", "SECOND-REF"))
    assert result["partial"] and result["coverage"]["represented_alerts"] == 1
    rag_audit = result["provenance"]["rag"]
    assert rag_audit["status"] == "partial" and rag_audit["submitted_chunks"] == 1
    assert [ref["document_id"] for ref in rag_audit["references"]] == ["101"]


@pytest.mark.parametrize("finish, usage, expected", [
    ("stop", {"prompt_tokens": 80, "completion_tokens": 24}, "within_estimate"),
    ("length", None, "output_truncated"),
    ("stop", None, "unverified"),
    ("stop", {"prompt_tokens": 1999, "completion_tokens": 100}, "input_over_budget"),
    ("stop", {"prompt_tokens": 80, "completion_tokens": 513}, "output_over_budget"),
])
def test_cloud_context_contract_uses_mock_and_checks_usage(finish, usage, expected):
    markers = ["FIRST-172", "MIDDLE-682", "RAG-835", "LAST-923"]
    text = " ".join(markers)
    payload = json.dumps({
        "summary": "Synthetic context markers were found.", "key_findings": markers,
        "severity": "low", "mitre": [], "confidence": 90, "next_steps": ["Review fixture."],
        "response_language": "en", "assessment_basis": {
            "observed_facts": ["Four markers are present."], "inferences": ["The text is a fixture."],
            "uncertainties": ["No real-world inference is supported."], "limitations": ["Synthetic data."],
        },
    })
    calls = []

    def transport(request):
        calls.append(request)
        assert request["messages"][1]["content"] == text
        assert request["response_format"]["json_schema"]["strict"]
        assert request["max_tokens"] == 512
        yield {"choices": [{"delta": {"content": payload}}]}
        yield {"choices": [{"delta": {}, "finish_reason": finish}], "usage": usage}

    args = {"model": "synthetic-cloud", "max_context_tokens": 2048, "max_output_tokens": 512,
            "transport": transport}
    with pytest.raises(ValueError, match="disabled"):
        analyze_cloud_window("Copy fixture identifiers", text, **args)
    result, audit = analyze_cloud_window("Copy fixture identifiers", text, enabled=True, **args)
    assert result["key_findings"] == markers and len(calls) == 1
    assert audit["context_budget"]["status"] == expected
    assert audit["partial"] is (expected != "within_estimate")
    assert 0 <= audit["timings_ms"]["ttfb"] <= audit["timings_ms"]["model"]
    assert all(marker not in json.dumps(audit) for marker in markers)
    result, audit = analyze_cloud_window("Copy fixture identifiers", text * 200, enabled=True, **args)
    assert result is None and len(calls) == 1 and audit["context_budget"]["status"] == "blocked"
