"""#52: window investigation ghi timings_ms.investigation (và duration_ms từng target) để tách độ trễ điều tra.

Indexer giả lập trễ cố định mỗi truy vấn; dữ liệu tổng hợp (RFC 5737).
"""
import json
import time

import analysis_service
import dashboard_reports
import dashboard_worker
import investigation_service
import window_investigation
from dashboard_store import DashboardStore

QUERY_DELAY_S = 0.03


def _cfg(tmp_path, *, enabled=True):
    return {
        "wazuh_indexer": {"host": "192.0.2.10", "port": 9200, "protocol": "https", "user": "admin",
                          "password": "CHANGE_ME", "verify_ssl": False, "timeout": 15},
        "ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
        "extractor": {"fields": []},
        "rag": {"enabled": False, "data_dir": str(tmp_path)},
        "dashboard": {},
        "playbooks": {"enabled": True},
        "investigation": {"enabled": enabled, "pilot_rules": ["5715", "5760"], "max_targets_per_window": 2,
                          "max_queries_per_target": 4, "per_query_timeout_seconds": 10, "retention_days": 30},
    }


def _hit(rule_id, level, log, dstuser="alice"):
    return {"_index": "wazuh-alerts-2026.12.10", "_id": f"id-{rule_id}", "_source": {
        "timestamp": "2026-12-10T10:00:00Z", "rule": {"id": rule_id, "level": level, "description": f"rule {rule_id}"},
        "agent": {"id": "001", "name": "victim-ubuntu"}, "data": {"srcip": "203.0.113.50", "dstuser": dstuser},
        "full_log": log}}


HITS = [
    _hit("5715", 5, "sshd[11]: Accepted password for alice from 203.0.113.50 port 2222 ssh2"),
    _hit("5760", 10, "sshd[12]: Failed password for root from 203.0.113.50 port 2223 ssh2", dstuser="root"),
]


def _slow_indexer(monkeypatch):
    calls = []

    def fake(_req_fn, _cfg, _path, **_kwargs):
        calls.append(1)
        time.sleep(QUERY_DELAY_S)
        return {"timed_out": False, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
                "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}

    monkeypatch.setattr(investigation_service, "_indexer_json", fake)
    return calls


def _stub_model(monkeypatch):
    monkeypatch.setattr(analysis_service, "analyze_window", lambda prompt, **kw: (
        {"summary": "Tổng hợp sự kiện SSH.", "severity": "medium", "key_findings": [], "mitre": [],
         "next_steps": []}, {"output_origin": "ollama_model", "timings_ms": {"model": 1.0}}))


def test_window_analysis_records_investigation_timing_separately_from_prompt(monkeypatch, tmp_path):
    calls = _slow_indexer(monkeypatch)
    _stub_model(monkeypatch)
    out = analysis_service.AnalysisService(_cfg(tmp_path)).analyze_aggregate(
        analysis_service.aggregate_alerts(HITS), "qwen2.5:7b")
    timings = out["provenance"]["timings_ms"]
    floor_ms = len(calls) * QUERY_DELAY_S * 1000
    assert len(calls) >= 2
    assert timings["investigation"] >= floor_ms
    # prompt không còn cộng dồn thời gian điều tra (giống rag đã tách riêng).
    assert timings["prompt"] < floor_ms
    targets = out["provenance"]["investigation"]["targets"]
    assert len(targets) == 2
    durations = [t["duration_ms"] for t in targets]
    assert all(d >= QUERY_DELAY_S * 1000 for d in durations)
    assert sum(durations) <= timings["investigation"]
    # Kết quả phân tích (nội dung hiển thị) không mang số đo thời gian.
    assert all("duration_ms" not in t for t in out["analysis"]["investigation_evidence"]["targets"])


def test_investigation_timing_is_null_when_not_run(monkeypatch, tmp_path):
    calls = _slow_indexer(monkeypatch)
    _stub_model(monkeypatch)
    agg = analysis_service.aggregate_alerts(HITS)
    disabled = analysis_service.AnalysisService(_cfg(tmp_path, enabled=False)).analyze_aggregate(agg, "qwen2.5:7b")
    no_target = analysis_service.AnalysisService(_cfg(tmp_path)).analyze_aggregate(
        analysis_service.aggregate_alerts([_hit("999999", 3, "unrelated")]), "qwen2.5:7b")
    assert calls == []
    for out in (disabled, no_target):
        assert "investigation" in out["provenance"]["timings_ms"]
        assert out["provenance"]["timings_ms"]["investigation"] is None


def test_supplied_investigation_evidence_is_not_timed_as_pipeline_investigation(monkeypatch, tmp_path):
    _slow_indexer(monkeypatch)
    _stub_model(monkeypatch)
    cfg = _cfg(tmp_path)
    agg = analysis_service.aggregate_alerts(HITS)
    bundle = window_investigation.run_window_investigation(cfg, agg, [])
    out = analysis_service.AnalysisService(_cfg(tmp_path, enabled=False)).analyze_aggregate(
        agg, "qwen2.5:7b", investigation_evidence=bundle)
    # Bằng chứng do bên gọi cung cấp: độ trễ đo ở phía bên gọi, pipeline không gán số đo của mình.
    assert out["provenance"]["investigation"]["target_count"] == 2
    assert out["provenance"]["timings_ms"]["investigation"] is None


def test_sanitizer_keeps_only_valid_target_durations():
    base = {"rule_id": "5715", "group_key": "g", "overall_status": "complete", "decision": "evidence_complete"}
    keep = window_investigation._sanitize_target_record({**base, "duration_ms": 12.34567}, language="vi")
    assert keep["duration_ms"] == 12.346
    for bad in (-1, float("nan"), float("inf"), True, "12", None):
        assert "duration_ms" not in window_investigation._sanitize_target_record({**base, "duration_ms": bad},
                                                                               language="vi")


def test_worker_persists_investigation_timing_and_reports_target_durations(monkeypatch, tmp_path):
    _slow_indexer(monkeypatch)
    _stub_model(monkeypatch)
    cfg = _cfg(tmp_path)
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job("manual_window", "2026-12-10T09:50:00.000Z", "2026-12-10T10:10:00.000Z",
                              "qwen2.5:7b", "dashboard-v3")
    monkeypatch.setattr(dashboard_worker, "fetch_alerts_range",
                        lambda *args, **kwargs: {"total": len(HITS), "alerts": HITS})
    runtime = dashboard_worker.DashboardRuntime(store, cfg, analysis_service.AnalysisService(cfg))
    runtime._run_job(store.claim_next_job())

    detail = store.get_job_detail(job_id)
    v1 = dashboard_reports._job_report(detail, schema="v1")
    v2 = dashboard_reports._job_report(detail, schema="v2")
    timings = v1["metrics"]["window_analysis"]["timings_ms"]
    assert timings["investigation"] >= 2 * QUERY_DELAY_S * 1000
    assert timings["analysis"] >= timings["investigation"]
    for report_targets in (v1["metrics"]["window_analysis"]["investigation"]["targets"],
                           v2["audit"]["investigation"]["targets"]):
        assert all(t["duration_ms"] >= QUERY_DELAY_S * 1000 for t in report_targets)
    json.dumps(v2)  # vẫn serialize được


def test_worker_timings_always_carry_investigation_key(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path, enabled=False)
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job("manual_window", "2026-12-10T09:50:00.000Z", "2026-12-10T10:10:00.000Z",
                              "qwen2.5:7b", "dashboard-v3")
    monkeypatch.setattr(dashboard_worker, "fetch_alerts_range", lambda *args, **kwargs: {"total": 0, "alerts": []})
    runtime = dashboard_worker.DashboardRuntime(store, cfg, analysis_service.AnalysisService(cfg))
    runtime._run_job(store.claim_next_job())
    timings = store.get_job_detail(job_id)["metrics"]["window_analysis"]["timings_ms"]
    assert "investigation" in timings and timings["investigation"] is None
