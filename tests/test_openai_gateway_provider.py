"""Tests for opt-in OpenAI-compatible gateway window provider and routing."""
import json
from types import SimpleNamespace

import pytest
import requests

import analysis_service
import llm


def _valid_window_json(summary="Đã phân tích 5 alert SSH từ 203.0.113.50"):
    return json.dumps({
        "summary": summary,
        "severity": "medium",
        "key_findings": ["Phát hiện 5 lần đăng nhập thất bại qua SSH [5760]"],
        "mitre": ["T1110"],
        "next_steps": ["Kiểm tra nguồn 203.0.113.50 trong Indexer"],
        "response_language": "vi",
        "confidence": 85,
        "assessment_basis": {
            "observed_facts": ["5 alert rule 5760 từ 203.0.113.50"],
            "inferences": ["Có dấu hiệu thử mật khẩu SSH"],
            "uncertainties": ["Chưa xác minh đăng nhập thành công"],
            "limitations": ["Chỉ dựa trên cửa sổ 5 alert"],
        },
    }, ensure_ascii=False)


def _sample_aggregate():
    hits = [
        {
            "_index": "wazuh-alerts-test",
            "_id": f"id-5760-{i}",
            "_source": {
                "timestamp": f"2026-12-12T09:50:0{i}Z",
                "rule": {"id": "5760", "level": 10, "description": "sshd: authentication failed", "mitre": {"id": ["T1110"]}},
                "agent": {"id": "001", "name": "victim-ubuntu"},
                "data": {"srcip": "203.0.113.50", "dstuser": "alice"},
                "full_log": "Failed password for alice from 203.0.113.50",
            },
        }
        for i in range(5)
    ] + [
        {
            "_index": "wazuh-alerts-test",
            "_id": f"id-550-{i}",
            "_source": {
                "timestamp": f"2026-12-12T09:56:0{i}Z",
                "rule": {"id": "550", "level": 7, "description": "File modified", "mitre": {"id": ["T1565.001"]}},
                "agent": {"id": "001", "name": "victim-ubuntu"},
                "syscheck": {"path": f"/tmp/app-{i}.conf", "event": "modified"},
                "full_log": f"Checksum changed on /tmp/app-{i}.conf " + ("x" * 1800),
            },
        }
        for i in range(2)
    ]
    return analysis_service.aggregate_alerts(hits)


def test_openai_compatible_window_chat_happy_path_and_json_schema_fallback(monkeypatch):
    seen_calls = []

    class _Resp:
        def __init__(self, status_code, body):
            self.status_code = status_code
            self._body = body
            self.text = json.dumps(body)

        def json(self):
            return self._body

    def fake_post(url, headers=None, json=None, timeout=None, allow_redirects=None):
        seen_calls.append({"url": url, "headers": dict(headers or {}), "json": dict(json or {})})
        if len(seen_calls) == 1:
            return _Resp(400, {"error": {"message": "response_format type json_schema is not supported"}})
        return _Resp(200, {
            "model": "gwai/deepseek-v4.1-flash-1017",
            "choices": [{"message": {"content": _valid_window_json()}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 312, "completion_tokens": 94},
        })

    monkeypatch.setattr(llm.requests, "post", fake_post)
    monkeypatch.setattr(
        llm.ollama_sdk,
        "Client",
        lambda **_kw: (_ for _ in ()).throw(AssertionError("Ollama SDK must not be called for openai_compatible")),
    )

    result, prov = llm.analyze_window(
        "WINDOW BODY",
        model="gwai/deepseek-v4.1-flash-1017",
        base_url="http://localhost:20128/v1",
        timeout=30,
        language="vi",
        include_provenance=True,
        provider="openai_compatible",
        api_key="gw-test-token-redacted",
    )

    assert len(seen_calls) == 2
    assert seen_calls[0]["url"] == "http://localhost:20128/v1/chat/completions"
    assert seen_calls[0]["headers"]["Authorization"] == "Bearer gw-test-token-redacted"
    assert seen_calls[0]["json"]["response_format"]["type"] == "json_schema"
    assert seen_calls[1]["json"]["response_format"] == {"type": "json_object"}
    assert prov["provider"] == "openai_compatible"
    assert prov["transport"] == "openai /chat/completions"
    assert prov["output_origin"] == "ollama_model"
    assert prov["context_budget"]["status"] == "within_estimate"
    assert prov["prompt_eval_count"] == 312
    assert prov["eval_count"] == 94
    assert result["severity"] == "medium"


def test_openai_compatible_redacts_api_key_on_error_and_allows_context_length_retry(monkeypatch):
    def failing_post(*_args, **_kwargs):
        raise requests.ConnectionError("Bearer gw-secret-must-not-leak")

    monkeypatch.setattr(llm.requests, "post", failing_post)
    with pytest.raises(RuntimeError) as exc_info:
        llm._openai_compatible_window_chat(
            "http://localhost:20128/v1",
            "gw-secret-must-not-leak",
            10,
            model="gwai/deepseek-v4.1-flash-1017",
            messages=[{"role": "user", "content": "hi"}],
            schema=llm.WINDOW_OUTPUT_SCHEMA,
            options={"temperature": 0, "top_p": 1, "num_predict": 512},
        )
    assert "gw-secret-must-not-leak" not in str(exc_info.value)

    call_lens = []

    class _Resp:
        def __init__(self, status_code, body):
            self.status_code = status_code
            self._body = body
            self.text = json.dumps(body)

        def json(self):
            return self._body

    def retry_post(_url, headers=None, json=None, **_kwargs):
        msg_len = len(json["messages"][1]["content"])
        call_lens.append(msg_len)
        if len(call_lens) == 1:
            return _Resp(400, {"error": {"message": "maximum context length exceeded"}})
        return _Resp(200, {
            "model": "gwai/deepseek-v4.1-flash-1017",
            "choices": [{"message": {"content": _valid_window_json()}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 220, "completion_tokens": 80},
        })

    monkeypatch.setattr(llm.requests, "post", retry_post)
    cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 120},
        "wazuh_indexer": {"host": "192.0.2.10", "port": 9200, "protocol": "https", "user": "r", "password": "x", "verify_ssl": False},
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "playbooks": {"enabled": False},
        "dashboard": {"max_groups_in_prompt": 10, "max_window_prompt_chars": 24000, "min_output_tokens": 512},
        "gateway": {
            "enabled": True,
            "base_url": "http://localhost:20128/v1",
            "api_key_env": "TEST_SIEM_GW_KEY",
            "models": ["gwai/deepseek-v4.1-flash-1017"],
            "timeout": 45,
        },
    }
    monkeypatch.setenv("TEST_SIEM_GW_KEY", "gw-env-token-abc")
    svc = analysis_service.AnalysisService(cfg, background_rag=False)
    out = svc.analyze_aggregate(_sample_aggregate(), model="gwai/deepseek-v4.1-flash-1017", language="vi")
    assert len(call_lens) == 2
    assert call_lens[1] < call_lens[0]
    assert out["provenance"]["provider"] == "openai_compatible"
    assert out["provenance"]["context_budget"]["context_length_retry"] == "retried"


def test_analysis_service_routes_only_configured_gateway_models_and_keeps_ollama_default(monkeypatch):
    recorded = []

    def fake_analyze_window(*args, **kwargs):
        recorded.append(kwargs)
        return json.loads(_valid_window_json()), {
            "provider": kwargs.get("provider", "ollama"),
            "output_origin": "ollama_model",
            "timings_ms": {"prompt": 1.0, "model": 2.0},
            "context_budget": {"status": "within_estimate", "num_predict": 2048, "min_output_target": 2048, "output_fit": "not_needed"},
        }

    monkeypatch.setattr(analysis_service, "analyze_window", fake_analyze_window)
    cfg = {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 120},
        "wazuh_indexer": {"host": "192.0.2.10", "port": 9200, "protocol": "https", "user": "r", "password": "x", "verify_ssl": False},
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "playbooks": {"enabled": False},
        "gateway": {
            "enabled": True,
            "base_url": "http://localhost:20128/v1",
            "api_key": "gw-inline-test-token",
            "models": ["gwai/deepseek-v4.1-flash-1017"],
        },
    }
    svc = analysis_service.AnalysisService(cfg, background_rag=False)

    # Configured gateway model routes to openai_compatible
    svc.analyze_aggregate(_sample_aggregate(), model="gwai/deepseek-v4.1-flash-1017", language="vi")
    assert recorded[-1]["provider"] == "openai_compatible"
    assert recorded[-1]["base_url"] == "http://localhost:20128/v1"
    assert recorded[-1]["api_key"] == "gw-inline-test-token"

    # Unlisted local Ollama model preserves exact legacy Ollama kwargs (no provider/api_key passed)
    svc.analyze_aggregate(_sample_aggregate(), model="qwen2.5:3b", language="vi")
    assert "provider" not in recorded[-1]
    assert "api_key" not in recorded[-1]
    assert recorded[-1]["base_url"] == "http://localhost:11434"
