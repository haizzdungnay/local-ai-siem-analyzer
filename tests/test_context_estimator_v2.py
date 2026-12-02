"""Estimator utf8_digit_hex_v2 and Ollama plain-string HTTP 400 context errors (#34)."""
import json
from types import SimpleNamespace

import pytest

import analysis_service
import context_budget
import dashboard_worker
import llm
from dashboard_store import DashboardStore

FIM_LINE = (
    "File '/etc/passwd' modified Mode: realtime Changed attributes: size,inode,mtime,md5,sha1,sha256 "
    "Size changed from '3090' to '3141' Old modification time was: '1796106505', now it is '1796106586' "
    "Old inode was: '1838151', now it is '1838129' "
    "Old md5sum was: '10e4adc653a9705e3fb55918972a1808' New md5sum is : '0dc57b95441a1a93852e6f8134096ef0' "
    "Old sha1sum was: '445139895c0de9e6a96b7005d80c2e8b116769c1' "
    "New sha1sum is : '3797d60b7f9c07449fb8357851e2a04d13c30ac0' "
    "Old sha256sum was: 'fc765710df4ff424926223f58b00c19adcce9ccae4632287b65ef2e0cb37aab3' "
    "New sha256sum is : '74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2'\n"
)
SUDO_LINE = ("Dec 1 13:12:44 trnguyn-virtual-machine sudo: trnguyn : TTY=pts/0 ; PWD=/root ; USER=root ; "
             "COMMAND=/bin/bash session opened for user root by uid 1000 successful sudo to root executed\n")
# Measured with qwen2.5:7b on Ollama 0.40.19 (prompt_eval_count, one user message).
SAMPLES = [(FIM_LINE * 20, 12700, 8089), (SUDO_LINE * 20, 3660, 1289)]
CONTEXT_ERROR = ("the prompt is longer than the context length currently available to the model; "
                 "shorten the prompt, adjust the context length in settings, or use a model with a longer context length")


def _prompt_only_estimate(text):
    budget = context_budget.plan_context([{"content": text}], {}, 10**6, 1)
    return budget["estimated_message_count"]


@pytest.mark.parametrize("text, size, measured", SAMPLES, ids=["fim_rule550", "sudo_pam"])
def test_estimator_tracks_measured_tokens(text, size, measured):
    assert len(text.encode("utf-8")) == size
    estimate = _prompt_only_estimate(text)
    assert measured <= estimate <= measured * 1.15


def test_estimator_name_and_keys():
    budget = context_budget.plan_context([{"content": "abc"}], {}, 4096, 100)
    assert budget["estimator"] == "utf8_digit_hex_v2"
    assert {"context_limit", "requested_output", "output_limit", "prompt_chars", "schema_chars",
            "estimated_message_count", "estimated_prompt_count"} <= set(budget)


def _post(status, body):
    def post(url, *, json, timeout, allow_redirects):
        return SimpleNamespace(status_code=status, json=lambda: body)
    return post


@pytest.mark.parametrize("body", [
    {"error": CONTEXT_ERROR},
    {"error": CONTEXT_ERROR.upper()},
    {"error": '{"error":{"type":"exceed_context_size_error","message":"x"}}'},
    {"error": {"type": "exceed_context_size_error"}},
])
def test_context_400_maps_to_context_length(monkeypatch, body):
    monkeypatch.setattr(llm.requests, "post", _post(400, body))
    assert llm._ollama_window_chat("http://localhost:11434", 5, model="m") == {"done_reason": "context_length"}


@pytest.mark.parametrize("body", [{"error": "model not found"}, {"error": {"type": "other"}}, {}])
def test_other_400_still_raises(monkeypatch, body):
    monkeypatch.setattr(llm.requests, "post", _post(400, body))
    with pytest.raises(RuntimeError, match="HTTP 400"):
        llm._ollama_window_chat("http://localhost:11434", 5, model="m")


def test_plain_string_400_gives_input_over_budget_audit(monkeypatch):
    monkeypatch.setattr(llm.requests, "post", _post(400, {"error": CONTEXT_ERROR}))
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace(
        show=lambda _: {"modelinfo": {}}, ps=lambda: {"models": []}))
    result, audit = llm.analyze_window("Synthetic window", language="en", include_provenance=True)
    assert result["severity"] == "unknown"
    assert audit["context_budget"]["status"] == "input_over_budget"


def test_dashboard_job_is_partial_not_failed(tmp_path, monkeypatch):
    hit = {"_index": "wazuh-alerts-test", "_id": "e1", "_source": {
        "timestamp": "2026-12-01T10:00:00Z", "full_log": "synthetic",
        "rule": {"id": "5503", "level": 5, "description": "PAM message"}}}
    monkeypatch.setattr(dashboard_worker, "fetch_alerts_range",
                        lambda *a, **k: {"total": 1, "alerts": [hit]})
    monkeypatch.setattr(dashboard_worker, "fetch_alerts_window",
                        lambda *a, **k: {"total": 1, "alerts": [hit]})
    monkeypatch.setattr(llm.requests, "post", _post(400, {"error": CONTEXT_ERROR}))
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace(
        show=lambda _: {"modelinfo": {}}, ps=lambda: {"models": []}))
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **kw: {"num_ctx": 8192})
    cfg = {"ollama": {"base_url": "http://localhost:11434"}, "rag": {"enabled": False}}
    service = analysis_service.AnalysisService(cfg)
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job("manual_window", "2026-12-01T09:50:00Z", "2026-12-01T10:10:00Z",
                              "qwen2.5:7b", analysis_service.ANALYSIS_VERSION, language="en",
                              attack_chain=False, llm_parameters={"num_ctx": 8192, "max_tokens": 1024})
    runtime = dashboard_worker.DashboardRuntime(store, cfg, service)
    runtime._run_job(store.claim_next_job())
    job = store.get_job_detail(job_id)
    assert job["status"] == "partial", job["error"]
    assert job["results"][0]["result"]["severity"] == "unknown"
