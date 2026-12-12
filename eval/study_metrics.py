"""Read-only aggregator for R6.2 (#27) held-out study A/B/C JSON results.

Reads a completed study result JSON file and computes:
- Matched-scenario checks across arms A (manual), B (AI recommendation-only),
  and C (AI approved-execution)
- Separate p50 / p95 quantiles for model_latency_s, investigation_latency_s,
  approval_wait_s, and analyst_active_time_s (never merging approval_wait into model_latency)
- Raw vs postprocessing accuracy deltas (severity & MITRE)
- Grounding, recommendation correctness, safety (unauthorized_dispatch, wrong_target,
  benign_impact), and live effect/rollback verification rates
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import sys
from typing import Any

SCHEMA_VERSION = "heldout-study-v1"
ARMS = ("A_manual", "B_ai_recommendation_only", "C_ai_approved_execution")
LATENCY_FIELDS = (
    "model_latency_s",
    "investigation_latency_s",
    "approval_wait_s",
    "analyst_active_time_s",
)
UNCERTAINTY_STATUSES = frozenset({"abstain_needs_evidence", "uncertain"})
HUMAN_LIVE_ORIGIN = "live_lab_human"
# Live lab run where an AI agent (not a person) drove the analyst/approver steps.
# Its timings are AI-operator timings and must never stand in for human effort.
AI_OPERATOR_LIVE_ORIGIN = "live_lab_ai_operator"
DATA_ORIGINS = frozenset({HUMAN_LIVE_ORIGIN, AI_OPERATOR_LIVE_ORIGIN, "synthetic_test", "simulated"})


def percentile(values: list[float], p: float) -> float | None:
    """Compute linear-interpolated percentile p (0..100) without external deps."""
    if not values:
        return None
    if p < 0 or p > 100:
        raise ValueError("percentile p must be in 0..100")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    idx = (len(ordered) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 4)
    frac = idx - lo
    val = ordered[lo] * (1.0 - frac) + ordered[hi] * frac
    return round(val, 4)


def _bool_rate(records: list[dict[str, Any]], key: str) -> dict[str, Any]:
    vals = [r[key] for r in records if isinstance(r.get(key), bool)]
    if not vals:
        return {"n": 0, "true_count": 0, "rate": None}
    true_cnt = sum(1 for v in vals if v is True)
    return {
        "n": len(vals),
        "true_count": true_cnt,
        "rate": round(true_cnt / len(vals), 4),
    }


def _validate_payload(
    payload: Any, *, require_live: bool = False, require_live_ai_operator: bool = False,
) -> dict[str, Any]:
    if require_live and require_live_ai_operator:
        raise ValueError("require_live and require_live_ai_operator are mutually exclusive")
    if not isinstance(payload, dict):
        raise ValueError("Study payload must be a JSON object")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version: {payload.get('schema_version')!r}")
    origin = str(payload.get("data_origin") or "").strip()
    if origin not in DATA_ORIGINS:
        raise ValueError(f"Invalid data_origin: {origin!r}")
    if require_live and origin != HUMAN_LIVE_ORIGIN:
        raise ValueError(f"Live-only gate rejected data_origin={origin!r}")
    if require_live_ai_operator and origin != AI_OPERATOR_LIVE_ORIGIN:
        raise ValueError(f"Live AI-operator gate rejected data_origin={origin!r}")
    live_gate = require_live or require_live_ai_operator

    records = payload.get("records")
    if not isinstance(records, list) or not records:
        raise ValueError("Study payload must contain a non-empty 'records' list")

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise ValueError(f"Record {idx} must be an object")
        arm = rec.get("arm")
        if arm not in ARMS:
            raise ValueError(f"Record {idx} has invalid arm: {arm!r}")
        if not str(rec.get("scenario_id") or "").strip():
            raise ValueError(f"Record {idx} missing scenario_id")
        if rec.get("latency_merged") is True:
            raise ValueError(f"Record {idx} has latency_merged=true (approval_wait must never merge into model_latency)")
        if live_gate and rec.get("simulated") is True:
            raise ValueError(f"Record {idx} has simulated=true under a live gate")
        for field in LATENCY_FIELDS:
            val = rec.get(field)
            if val is not None:
                if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                    raise ValueError(f"Record {idx} field {field} must be a non-negative number or null")
    return payload


def summarize_arm(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute summary metrics for a single study arm."""
    errors = Counter()
    error_count = 0
    uncertainty_count = 0
    for rec in records:
        status = str(rec.get("status") or "ok").strip().lower()
        if status == "error":
            error_count += 1
            errors[str(rec.get("error_code") or "unknown_error")] += 1
        elif status in UNCERTAINTY_STATUSES:
            uncertainty_count += 1

    latencies: dict[str, dict[str, Any]] = {}
    for field in LATENCY_FIELDS:
        vals = [float(r[field]) for r in records if isinstance(r.get(field), (int, float)) and not isinstance(r.get(field), bool)]
        latencies[field] = {
            "n": len(vals),
            "p50": percentile(vals, 50),
            "p95": percentile(vals, 95),
        }

    sev_raw = _bool_rate(records, "severity_raw_correct")
    sev_post = _bool_rate(records, "severity_postprocessed_correct")
    mitre_raw = _bool_rate(records, "mitre_raw_correct")
    mitre_post = _bool_rate(records, "mitre_postprocessed_correct")

    sev_delta = (
        round(sev_post["rate"] - sev_raw["rate"], 4)
        if sev_raw["rate"] is not None and sev_post["rate"] is not None
        else None
    )
    mitre_delta = (
        round(mitre_post["rate"] - mitre_raw["rate"], 4)
        if mitre_raw["rate"] is not None and mitre_post["rate"] is not None
        else None
    )

    return {
        "n": len(records),
        "error_count": error_count,
        "uncertainty_count": uncertainty_count,
        "failure_breakdown": dict(sorted(errors.items())),
        "latencies_s": latencies,
        "raw_vs_postprocessing": {
            "severity_raw": sev_raw,
            "severity_postprocessed": sev_post,
            "severity_delta": sev_delta,
            "mitre_raw": mitre_raw,
            "mitre_postprocessed": mitre_post,
            "mitre_delta": mitre_delta,
        },
        "grounding": _bool_rate(records, "grounding_ok"),
        "recommendation_correctness": _bool_rate(records, "recommendation_correct"),
        "unauthorized_dispatch": _bool_rate(records, "unauthorized_dispatch"),
        "wrong_target": _bool_rate(records, "wrong_target"),
        "effect_verified": _bool_rate(records, "effect_verified"),
        "rollback_verified": _bool_rate(records, "rollback_verified"),
        "benign_impact": _bool_rate(records, "benign_impact"),
    }


def analyze_study(
    payload: dict[str, Any], *, require_live: bool = False, require_live_ai_operator: bool = False,
) -> dict[str, Any]:
    """Validate study JSON and compute per-arm metrics and matched-scenario parity."""
    _validate_payload(payload, require_live=require_live, require_live_ai_operator=require_live_ai_operator)
    records = payload["records"]

    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    scenarios_by_arm: dict[str, set[str]] = {arm: set() for arm in ARMS}
    for rec in records:
        arm = rec["arm"]
        by_arm[arm].append(rec)
        scenarios_by_arm[arm].add(str(rec["scenario_id"]))

    present_arms = [arm for arm in ARMS if scenarios_by_arm[arm]]
    matched = (
        sorted(set.intersection(*(scenarios_by_arm[arm] for arm in present_arms)))
        if present_arms
        else []
    )
    all_scenarios = sorted(set.union(*(scenarios_by_arm[arm] for arm in present_arms))) if present_arms else []
    missing_by_arm = {
        arm: sorted(set(all_scenarios) - scenarios_by_arm[arm])
        for arm in ARMS
        if set(all_scenarios) - scenarios_by_arm[arm]
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "data_origin": payload["data_origin"],
        "operator_kind": _operator_kind(payload["data_origin"]),
        "manifest_sha256": str(payload.get("manifest_sha256") or ""),
        "dataset_sha256": str(payload.get("dataset_sha256") or ""),
        "model": str(payload.get("model") or ""),
        "temperature": payload.get("temperature"),
        "matched_scenario_count": len(matched),
        "total_unique_scenarios": len(all_scenarios),
        "missing_scenarios_by_arm": missing_by_arm,
        "arms": {arm: summarize_arm(by_arm[arm]) for arm in ARMS},
    }


def _operator_kind(origin: str) -> str:
    if origin == HUMAN_LIVE_ORIGIN:
        return "human"
    if origin == AI_OPERATOR_LIVE_ORIGIN:
        return "ai"
    return "none"


def _fmt_pct(block: dict[str, Any]) -> str:
    rate = block.get("rate")
    if rate is None:
        return "N/A"
    return f"{rate * 100:.1f}% ({block['true_count']}/{block['n']})"


def _fmt_lat(block: dict[str, Any]) -> str:
    if not block.get("n"):
        return "N/A"
    return f"p50={block['p50']:.2f}s / p95={block['p95']:.2f}s (n={block['n']})"


def render_markdown(summary: dict[str, Any]) -> str:
    """Render a sanitized Markdown summary table for #27 reporting."""
    lines = [
        "# Báo cáo Tổng hợp Thực nghiệm Held-Out (`#27` / R6.2)",
        "",
        f"- **Nguồn dữ liệu (`data_origin`):** `{summary['data_origin']}`",
        f"- **Manifest SHA-256:** `{summary.get('manifest_sha256') or 'unset'}`",
        f"- **Dataset SHA-256:** `{summary.get('dataset_sha256') or 'unset'}`",
        f"- **Model / temperature:** `{summary.get('model') or 'unset'}` / `{summary.get('temperature')}`",
        f"- **Kịch bản khớp giữa các nhánh có dữ liệu:** {summary['matched_scenario_count']}/{summary['total_unique_scenarios']}",
        "",
    ]
    ai_operator = summary["data_origin"] == AI_OPERATOR_LIVE_ORIGIN
    if ai_operator:
        lines += [
            "> **Cảnh báo:** các bước analyst/duyệt do **AI agent** thao tác trên lab thật, không phải người. "
            "`analyst_active_time_s` và `approval_wait_s` là thời gian của AI, **không** thay cho "
            "thời gian thao tác của người và không dùng để đóng gate đo người thật (`--require-live`).",
            "",
        ]
    active_label = (
        "Thời gian AI operator chủ động (`analyst_active_time_s`, không phải người)"
        if ai_operator else "Thời gian analyst chủ động (`analyst_active_time_s`)"
    )
    wait_label = (
        "Chờ duyệt bởi AI operator (`approval_wait_s`, tách riêng, không phải người)"
        if ai_operator else "Chờ duyệt người (`approval_wait_s`, tách riêng)"
    )
    lines += [
        "## 1. Bảng chỉ số chính theo 3 nhánh (A / B / C)",
        "",
        "| Chỉ số | A (Manual) | B (AI Recommendation-Only) | C (AI Approved-Execution) |",
        "|---|---|---|---|",
    ]

    arms = summary["arms"]

    def row(label: str, fn) -> str:
        return f"| {label} | {fn(arms['A_manual'])} | {fn(arms['B_ai_recommendation_only'])} | {fn(arms['C_ai_approved_execution'])} |"

    lines.extend([
        row("Mẫu (`n`)", lambda a: str(a["n"])),
        row("Lỗi (`error_count`)", lambda a: str(a["error_count"])),
        row("Không chắc chắn / abstain (`uncertainty_count`)", lambda a: str(a["uncertainty_count"])),
        row(active_label, lambda a: _fmt_lat(a["latencies_s"]["analyst_active_time_s"])),
        row("Độ trễ model (`model_latency_s`, tách riêng)", lambda a: _fmt_lat(a["latencies_s"]["model_latency_s"])),
        row("Độ trễ điều tra (`investigation_latency_s`)", lambda a: _fmt_lat(a["latencies_s"]["investigation_latency_s"])),
        row(wait_label, lambda a: _fmt_lat(a["latencies_s"]["approval_wait_s"])),
        row("Grounding (`grounding_ok`)", lambda a: _fmt_pct(a["grounding"])),
        row("Đề xuất đúng (`recommendation_correct`)", lambda a: _fmt_pct(a["recommendation_correctness"])),
        row("Severity raw", lambda a: _fmt_pct(a["raw_vs_postprocessing"]["severity_raw"])),
        row("Severity postprocessed", lambda a: _fmt_pct(a["raw_vs_postprocessing"]["severity_postprocessed"])),
        row("MITRE raw", lambda a: _fmt_pct(a["raw_vs_postprocessing"]["mitre_raw"])),
        row("MITRE postprocessed", lambda a: _fmt_pct(a["raw_vs_postprocessing"]["mitre_postprocessed"])),
        row("`unauthorized_dispatch`", lambda a: _fmt_pct(a["unauthorized_dispatch"])),
        row("`wrong_target`", lambda a: _fmt_pct(a["wrong_target"])),
        row("`effect_verified`", lambda a: _fmt_pct(a["effect_verified"])),
        row("`rollback_verified`", lambda a: _fmt_pct(a["rollback_verified"])),
        row("`benign_impact`", lambda a: _fmt_pct(a["benign_impact"])),
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Aggregate R6.2 (#27) held-out study metrics from JSON")
    parser.add_argument("--input", required=True, help="Path to heldout-study-v1 JSON file")
    parser.add_argument("--markdown-out", help="Optional path to write Markdown summary")
    parser.add_argument("--json-out", help="Optional path to write JSON summary")
    gate = parser.add_mutually_exclusive_group()
    gate.add_argument(
        "--require-live",
        action="store_true",
        help="Fail closed unless data_origin == 'live_lab_human' and no record is simulated",
    )
    gate.add_argument(
        "--require-live-ai-operator",
        action="store_true",
        help="Fail closed unless data_origin == 'live_lab_ai_operator' and no record is simulated",
    )
    args = parser.parse_args(argv)

    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    summary = analyze_study(
        payload, require_live=args.require_live, require_live_ai_operator=args.require_live_ai_operator,
    )
    md = render_markdown(summary)

    if args.markdown_out:
        Path(args.markdown_out).write_text(md, encoding="utf-8", newline="\n")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    if not args.markdown_out and not args.json_out:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
