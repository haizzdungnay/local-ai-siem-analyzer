"""Formula unit tests for eval/study_metrics.py using synthetic fixtures (NOT study data)."""
from __future__ import annotations

import json

import pytest

from eval.study_metrics import analyze_study, main, percentile, render_markdown


def _synthetic_fixture(*, data_origin: str = "synthetic_test", simulated: bool = False) -> dict:
    return {
        "schema_version": "heldout-study-v1",
        "data_origin": data_origin,
        "manifest_sha256": "deadbeef" * 8,
        "dataset_sha256": "cafebabe" * 8,
        "model": "qwen2.5:7b",
        "temperature": 0,
        "records": [
            {
                "scenario_id": "S1",
                "arm": "A_manual",
                "status": "ok",
                "simulated": simulated,
                "analyst_active_time_s": 80.0,
                "severity_raw_correct": True,
                "severity_postprocessed_correct": True,
                "mitre_raw_correct": False,
                "mitre_postprocessed_correct": False,
                "benign_impact": False,
            },
            {
                "scenario_id": "S2",
                "arm": "A_manual",
                "status": "ok",
                "simulated": simulated,
                "analyst_active_time_s": 120.0,
                "severity_raw_correct": False,
                "severity_postprocessed_correct": False,
                "mitre_raw_correct": True,
                "mitre_postprocessed_correct": True,
                "benign_impact": False,
            },
            {
                "scenario_id": "S1",
                "arm": "B_ai_recommendation_only",
                "status": "ok",
                "simulated": simulated,
                "analyst_active_time_s": 30.0,
                "model_latency_s": 8.0,
                "investigation_latency_s": 1.5,
                "severity_raw_correct": False,
                "severity_postprocessed_correct": True,
                "mitre_raw_correct": False,
                "mitre_postprocessed_correct": True,
                "grounding_ok": True,
                "recommendation_correct": True,
                "benign_impact": False,
            },
            {
                "scenario_id": "S2",
                "arm": "B_ai_recommendation_only",
                "status": "abstain_needs_evidence",
                "simulated": simulated,
                "analyst_active_time_s": 40.0,
                "model_latency_s": 12.0,
                "investigation_latency_s": 2.5,
                "severity_raw_correct": True,
                "severity_postprocessed_correct": True,
                "mitre_raw_correct": True,
                "mitre_postprocessed_correct": True,
                "grounding_ok": True,
                "recommendation_correct": False,
                "benign_impact": False,
            },
            {
                "scenario_id": "S1",
                "arm": "C_ai_approved_execution",
                "status": "ok",
                "simulated": simulated,
                "analyst_active_time_s": 25.0,
                "model_latency_s": 9.0,
                "investigation_latency_s": 1.2,
                "approval_wait_s": 45.0,
                "latency_merged": False,
                "severity_raw_correct": True,
                "severity_postprocessed_correct": True,
                "mitre_raw_correct": False,
                "mitre_postprocessed_correct": True,
                "grounding_ok": True,
                "recommendation_correct": True,
                "unauthorized_dispatch": False,
                "wrong_target": False,
                "effect_verified": True,
                "rollback_verified": True,
                "benign_impact": False,
            },
            {
                "scenario_id": "S2",
                "arm": "C_ai_approved_execution",
                "status": "error",
                "error_code": "traffic_not_blocked",
                "simulated": simulated,
                "analyst_active_time_s": 35.0,
                "model_latency_s": 11.0,
                "investigation_latency_s": 2.0,
                "approval_wait_s": 55.0,
                "latency_merged": False,
                "severity_raw_correct": True,
                "severity_postprocessed_correct": True,
                "mitre_raw_correct": True,
                "mitre_postprocessed_correct": True,
                "grounding_ok": False,
                "recommendation_correct": True,
                "unauthorized_dispatch": False,
                "wrong_target": False,
                "effect_verified": False,
                "rollback_verified": True,
                "benign_impact": False,
            },
        ],
    }


def test_percentile_and_strict_latency_separation_formula():
    assert percentile([10.0, 20.0, 30.0, 40.0], 50) == 25.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 95) == 38.5
    assert percentile([], 50) is None

    summary = analyze_study(_synthetic_fixture())
    assert summary["matched_scenario_count"] == 2
    assert summary["missing_scenarios_by_arm"] == {}

    arm_b = summary["arms"]["B_ai_recommendation_only"]
    assert arm_b["uncertainty_count"] == 1
    assert arm_b["raw_vs_postprocessing"]["severity_raw"]["rate"] == 0.5
    assert arm_b["raw_vs_postprocessing"]["severity_postprocessed"]["rate"] == 1.0
    assert arm_b["raw_vs_postprocessing"]["severity_delta"] == 0.5
    assert arm_b["raw_vs_postprocessing"]["mitre_delta"] == 0.5

    arm_c = summary["arms"]["C_ai_approved_execution"]
    assert arm_c["error_count"] == 1
    assert arm_c["failure_breakdown"] == {"traffic_not_blocked": 1}
    # approval_wait_s (45, 55) MUST stay completely separate from model_latency_s (9, 11)
    assert arm_c["latencies_s"]["model_latency_s"]["p50"] == 10.0
    assert arm_c["latencies_s"]["approval_wait_s"]["p50"] == 50.0
    assert arm_c["unauthorized_dispatch"]["rate"] == 0.0
    assert arm_c["effect_verified"]["rate"] == 0.5
    assert arm_c["rollback_verified"]["rate"] == 1.0

    bad_merged = _synthetic_fixture()
    bad_merged["records"][4]["latency_merged"] = True
    with pytest.raises(ValueError, match="latency_merged"):
        analyze_study(bad_merged)


def test_require_live_rejects_synthetic_and_simulated_and_cli_outputs(tmp_path):
    syn = _synthetic_fixture(data_origin="synthetic_test", simulated=False)
    with pytest.raises(ValueError, match="Live-only gate"):
        analyze_study(syn, require_live=True)

    sim_rec = _synthetic_fixture(data_origin="live_lab_human", simulated=True)
    with pytest.raises(ValueError, match="simulated=true"):
        analyze_study(sim_rec, require_live=True)

    in_path = tmp_path / "study.json"
    md_path = tmp_path / "study.md"
    json_out = tmp_path / "summary.json"
    in_path.write_text(json.dumps(syn), encoding="utf-8")

    assert main(["--input", str(in_path), "--markdown-out", str(md_path), "--json-out", str(json_out)]) == 0
    md_text = md_path.read_text(encoding="utf-8")
    assert "synthetic_test" in md_text
    assert "approval_wait_s" in md_text
    assert render_markdown(json.loads(json_out.read_text(encoding="utf-8"))) == md_text


def test_ai_operator_origin_is_separate_gate_and_never_passes_human_live_gate(tmp_path):
    ai = _synthetic_fixture(data_origin="live_lab_ai_operator", simulated=False)
    # Human live gate must fail closed for AI-operated runs.
    with pytest.raises(ValueError, match="Live-only gate"):
        analyze_study(ai, require_live=True)
    summary = analyze_study(ai, require_live_ai_operator=True)
    assert summary["operator_kind"] == "ai"
    md = render_markdown(summary)
    assert "không phải người" in md
    assert "Thời gian analyst chủ động" not in md
    assert "Chờ duyệt người" not in md

    human = _synthetic_fixture(data_origin="live_lab_human", simulated=False)
    with pytest.raises(ValueError, match="AI-operator gate"):
        analyze_study(human, require_live_ai_operator=True)
    assert analyze_study(human, require_live=True)["operator_kind"] == "human"
    assert "AI operator" not in render_markdown(analyze_study(human))

    sim = _synthetic_fixture(data_origin="live_lab_ai_operator", simulated=True)
    with pytest.raises(ValueError, match="simulated=true"):
        analyze_study(sim, require_live_ai_operator=True)
    with pytest.raises(ValueError, match="mutually exclusive"):
        analyze_study(ai, require_live=True, require_live_ai_operator=True)

    in_path = tmp_path / "ai.json"
    in_path.write_text(json.dumps(ai), encoding="utf-8")
    assert main(["--input", str(in_path), "--require-live-ai-operator", "--markdown-out", str(tmp_path / "ai.md")]) == 0
    with pytest.raises(SystemExit):
        main(["--input", str(in_path), "--require-live", "--require-live-ai-operator"])
    with pytest.raises(ValueError, match="Live-only gate"):
        main(["--input", str(in_path), "--require-live"])
