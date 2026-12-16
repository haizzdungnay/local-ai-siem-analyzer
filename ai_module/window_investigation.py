"""Window-level read-only investigation orchestrator and evidence formatter (R1.2 / #15)."""
from __future__ import annotations

import copy
import math
import re
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Callable

from dashboard_time import format_utc, parse_utc
from investigation_service import (
    HARD_MAX_QUERIES,
    HARD_MAX_TIMEOUT_SECONDS,
    INVESTIGATION_POLICY_VERSION,
    InvestigationError,
    InvestigationRequest,
    InvestigationService,
    _AGENT_ID_RE,
    _USERNAME_RE,
    _validate_ipv4,
    build_evidence_snapshot,
    evaluate_ssh_receipts,
)

WINDOW_INVESTIGATION_VERSION = "window-investigation-v1"
DEFAULT_PILOT_RULES = ("5715", "5760")
MAX_INVESTIGATION_TARGETS = 5
MAX_INVESTIGATION_PROMPT_CHARS = 1800
SSH_QUERY_SIGNALS = (
    "Q_prior_failures_24h",
    "Q_subsequent_success",
    "Q_historical_pair_30d",
    "Q_post_login_activity",
)

_TZ_COMPACT_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def _parse_utc_flexible(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = _TZ_COMPACT_RE.sub(r"\1:\2", value.strip())
    try:
        return parse_utc(text)
    except ValueError:
        return None


def _clean_identifier(value: Any, pattern: re.Pattern[str]) -> str:
    text = str(value or "").strip()
    return text if text and pattern.fullmatch(text) else ""


def _clean_ipv4(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        return _validate_ipv4(value.strip(), "source_ip")
    except InvestigationError:
        return ""


def _target_summary_text(target: dict[str, Any], language: str) -> str:
    lang = "en" if str(language or "vi").lower().startswith("en") else "vi"
    rule_id = str(target.get("rule_id") or "")
    status = str(target.get("overall_status") or "unanswered")
    decision = str(target.get("decision") or "abstain_needs_evidence")
    receipt_count = len(target.get("receipt_ids") or ())
    unanswered = list(target.get("unanswered_signals") or ())
    missing = list(target.get("missing_evidence_reasons") or ())
    if lang == "en":
        parts = [f"rule {rule_id}: {status}, decision={decision}, receipts={receipt_count}"]
        if unanswered:
            parts.append(f"unanswered={','.join(unanswered)}")
        if missing:
            parts.append(f"missing={'; '.join(missing[:3])}")
        return " | ".join(parts)
    parts = [f"rule {rule_id}: {status}, quyet_dinh={decision}, receipt={receipt_count}"]
    if unanswered:
        parts.append(f"chua_tra_loi={','.join(unanswered)}")
    if missing:
        parts.append(f"thieu_du_lieu={'; '.join(missing[:3])}")
    return " | ".join(parts)


def _sanitized_signals(signals: Any) -> tuple[dict[str, dict[str, Any]], list[str]]:
    cleaned: dict[str, dict[str, Any]] = {}
    unanswered: list[str] = []
    source = signals if isinstance(signals, dict) else {}
    for sig_name in SSH_QUERY_SIGNALS:
        entry = source.get(sig_name) if isinstance(source.get(sig_name), dict) else {}
        answer = str(entry.get("answer") or "unknown")
        if answer not in {"yes", "no", "unknown"}:
            answer = "unknown"
        receipt_ids = [
            str(rid)[:64] for rid in (entry.get("receipt_ids") or ())
            if isinstance(rid, str) and rid.strip()
        ]
        sig_out: dict[str, Any] = {
            "answer": answer,
            "receipt_ids": receipt_ids,
            "reason": str(entry.get("reason") or ("missing_receipt" if answer == "unknown" else ""))[:120],
        }
        if isinstance(entry.get("total_hits"), int):
            sig_out["total_hits"] = entry["total_hits"]
        if "partial" in entry:
            sig_out["partial"] = bool(entry["partial"])
        cleaned[sig_name] = sig_out
        if answer == "unknown":
            unanswered.append(sig_name)
    return cleaned, unanswered


def _sanitize_target_record(raw: dict[str, Any], *, language: str) -> dict[str, Any]:
    signals, unanswered = _sanitized_signals(raw.get("signals"))
    missing_reasons = [
        str(reason)[:200] for reason in (raw.get("missing_evidence_reasons") or ())
        if isinstance(reason, str) and reason.strip()
    ]
    receipt_ids = [
        str(rid)[:64] for rid in (raw.get("receipt_ids") or ())
        if isinstance(rid, str) and rid.strip()
    ]
    overall_status = str(raw.get("overall_status") or "unanswered")
    if overall_status not in {"complete", "partial", "error", "unanswered", "empty"}:
        overall_status = "unanswered"
    decision = str(raw.get("decision") or "abstain_needs_evidence")
    if decision not in {"evidence_complete", "abstain_needs_evidence"}:
        decision = "abstain_needs_evidence"
    if unanswered or overall_status != "complete":
        decision = "abstain_needs_evidence"
    budget = raw.get("budget") if isinstance(raw.get("budget"), dict) else {}
    record = {
        "rule_id": str(raw.get("rule_id") or "")[:32],
        "group_key": str(raw.get("group_key") or "")[:64],
        "agent_id": _clean_identifier(raw.get("agent_id"), _AGENT_ID_RE),
        "request_id": str(raw.get("request_id") or "")[:64],
        "snapshot_sha256": str(raw.get("snapshot_sha256") or "")[:64],
        "policy_version": str(raw.get("policy_version") or INVESTIGATION_POLICY_VERSION)[:64],
        "overall_status": overall_status,
        "decision": decision,
        "evidence_origin": str(raw.get("evidence_origin") or "code_evaluated_from_receipts")[:64],
        "receipt_ids": receipt_ids,
        "signals": signals,
        "unanswered_signals": unanswered,
        "missing_evidence_reasons": missing_reasons[:8],
        "budget": {
            "max_queries": int(budget.get("max_queries", 0) or 0),
            "queries_used": int(budget.get("queries_used", 0) or 0),
            "remaining_queries": int(budget.get("remaining_queries", 0) or 0),
        },
    }
    # #52: thời gian chạy truy vấn của target (ms), chỉ nhận số hữu hạn không âm.
    duration = raw.get("duration_ms")
    if (isinstance(duration, (int, float)) and not isinstance(duration, bool)
            and math.isfinite(duration) and duration >= 0):
        record["duration_ms"] = round(float(duration), 3)
    record["summary_text"] = _target_summary_text(record, language)
    return record


def _record_from_request(
    request: InvestigationRequest,
    *,
    rule_id: str = "",
    group_key: str = "",
    receipts: list[dict[str, Any]] | None = None,
    language: str = "vi",
) -> dict[str, Any]:
    snapshot = build_evidence_snapshot(request)
    evaluation = evaluate_ssh_receipts(request, receipts=receipts)
    overall = snapshot["overall_status"]
    if overall == "empty":
        overall = "unanswered"
    raw = {
        "rule_id": rule_id,
        "group_key": group_key,
        "agent_id": request.scope.agent_id,
        "request_id": request.request_id,
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "policy_version": snapshot["policy_version"],
        "overall_status": overall,
        "decision": evaluation["decision"],
        "evidence_origin": evaluation["evidence_origin"],
        "receipt_ids": list(snapshot["receipt_ids"]),
        "signals": evaluation["signals"],
        "missing_evidence_reasons": list(evaluation["missing_evidence_reasons"]),
        "budget": dict(snapshot["budget"]),
    }
    return _sanitize_target_record(raw, language=language)


def extract_investigation_targets(
    aggregate: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
    *,
    pilot_rules: tuple[str, ...] | list[str] = DEFAULT_PILOT_RULES,
    max_targets: int = 2,
) -> list[dict[str, Any]]:
    """Select bounded pilot SSH targets using verified alert fields (never inventing agent_id)."""
    if not isinstance(aggregate, dict) or aggregate.get("security_test_correlation"):
        return []
    allowed_rules = tuple(str(r) for r in pilot_rules if str(r) in DEFAULT_PILOT_RULES)
    if not allowed_rules:
        return []
    limit = min(MAX_INVESTIGATION_TARGETS, max(0, int(max_targets)))
    if limit <= 0:
        return []

    finding_order = {
        str(item.get("group_key") or ""): idx
        for idx, item in enumerate(findings or ())
        if isinstance(item, dict) and item.get("group_key")
    }
    candidates: list[tuple[int, int, dict[str, Any]]] = []
    for idx, group in enumerate(aggregate.get("groups") or ()):
        if not isinstance(group, dict):
            continue
        rule_id = str(group.get("rule_id") or "")
        if rule_id not in allowed_rules:
            continue
        gkey = str(group.get("group_key") or "")
        rank = finding_order.get(gkey, len(finding_order) + idx)
        candidates.append((rank, idx, group))
    candidates.sort(key=lambda item: (item[0], item[1]))

    targets: list[dict[str, Any]] = []
    for _, _, group in candidates[:limit]:
        samples = [s for s in (group.get("playbook_samples") or ()) if isinstance(s, dict)]
        entries = [*samples, group]
        agent_id = next(
            (_clean_identifier(e.get("agent_id"), _AGENT_ID_RE) for e in entries if _clean_identifier(e.get("agent_id"), _AGENT_ID_RE)),
            "",
        )
        source_ip = next(
            (_clean_ipv4(e.get("srcip") or e.get("source_ip")) for e in entries if _clean_ipv4(e.get("srcip") or e.get("source_ip"))),
            "",
        )
        username = ""
        for e in entries:
            for field in ("dstuser", "srcuser"):
                candidate = _clean_identifier(e.get(field), _USERNAME_RE)
                if candidate:
                    username = candidate
                    break
            if username:
                break

        parsed_times = [
            dt for e in entries
            for key in ("first_seen", "last_seen", "sample_timestamp")
            if (dt := _parse_utc_flexible(e.get(key))) is not None
        ]
        anchor_start = min(parsed_times) if parsed_times else None
        anchor_end = max(parsed_times) if parsed_times else None

        missing_fields: list[str] = []
        if not agent_id:
            missing_fields.append("agent_id")
        if anchor_start is None or anchor_end is None:
            missing_fields.append("timestamp")

        targets.append({
            "rule_id": str(group.get("rule_id") or ""),
            "group_key": str(group.get("group_key") or ""),
            "agent_id": agent_id,
            "source_ip": source_ip,
            "username": username,
            "anchor_start": anchor_start,
            "anchor_end": anchor_end,
            "missing_fields": missing_fields,
        })
    return targets


def _validate_positive_bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"investigation.{name} must be an integer in {minimum}..{maximum}")
    return value


def _execute_pilot_queries(
    service: InvestigationService,
    target: dict[str, Any],
    *,
    max_queries: int,
    timeout_s: int,
    retention_days: int | None,
    language: str,
) -> dict[str, Any]:
    missing_fields = list(target.get("missing_fields") or ())
    if missing_fields:
        return _sanitize_target_record({
            "rule_id": target["rule_id"],
            "group_key": target["group_key"],
            "agent_id": target.get("agent_id", ""),
            "request_id": "",
            "snapshot_sha256": "",
            "policy_version": INVESTIGATION_POLICY_VERSION,
            "overall_status": "unanswered",
            "decision": "abstain_needs_evidence",
            "evidence_origin": "unanswered_missing_scope",
            "receipt_ids": [],
            "signals": {},
            "missing_evidence_reasons": [f"missing_required_fields:{','.join(missing_fields)}"],
            "budget": {"max_queries": max_queries, "queries_used": 0, "remaining_queries": max_queries},
        }, language=language)

    anchor_start: datetime = target["anchor_start"]
    anchor_end: datetime = target["anchor_end"]
    now_utc = service.now()
    scope_end = min(now_utc, anchor_end + timedelta(minutes=15))
    if scope_end <= anchor_end:
        scope_end = anchor_end
    scope_start = scope_end - timedelta(days=30)
    if anchor_start < scope_start:
        anchor_start = scope_start
    if scope_end <= scope_start + timedelta(minutes=1):
        return _sanitize_target_record({
            "rule_id": target["rule_id"],
            "group_key": target["group_key"],
            "agent_id": target.get("agent_id", ""),
            "request_id": "",
            "snapshot_sha256": "",
            "policy_version": INVESTIGATION_POLICY_VERSION,
            "overall_status": "unanswered",
            "decision": "abstain_needs_evidence",
            "evidence_origin": "unanswered_invalid_window",
            "receipt_ids": [],
            "signals": {},
            "missing_evidence_reasons": ["invalid_window_span"],
            "budget": {"max_queries": max_queries, "queries_used": 0, "remaining_queries": max_queries},
        }, language=language)

    retention_earliest = (
        format_utc(scope_end - timedelta(days=retention_days))
        if retention_days is not None
        else None
    )
    source_ip = target.get("source_ip") or ""
    username = target.get("username") or ""
    # Không có srcip/username thì để danh sách rỗng (không giới hạn thêm); None bị
    # InvestigationScope từ chối và trước đây làm hỏng cả job cửa sổ (#65 L7).
    try:
        req = service.create_request(
            agent_id=target["agent_id"],
            start_utc=format_utc(scope_start),
            end_utc=format_utc(scope_end),
            allowed_source_ips=[source_ip] if source_ip else [],
            allowed_usernames=[username] if username else [],
            retention_earliest_utc=retention_earliest,
            max_queries=max_queries,
            per_query_timeout_seconds=timeout_s,
        )
    except InvestigationError as exc:
        # Điều tra chỉ là bằng chứng bổ sung: lỗi mở scope của một target được ghi
        # vào target đó (unanswered), không được làm thất bại phân tích cửa sổ.
        return _sanitize_target_record({
            "rule_id": target["rule_id"],
            "group_key": target["group_key"],
            "agent_id": target.get("agent_id", ""),
            "request_id": "",
            "snapshot_sha256": "",
            "policy_version": INVESTIGATION_POLICY_VERSION,
            "overall_status": "unanswered",
            "decision": "abstain_needs_evidence",
            "evidence_origin": "unanswered_scope_error",
            "receipt_ids": [],
            "signals": {},
            "missing_evidence_reasons": [exc.code],
            "budget": {"max_queries": max_queries, "queries_used": 0, "remaining_queries": max_queries},
        }, language=language)

    post_start = min(anchor_start, scope_end - timedelta(minutes=1))
    fail_end = min(scope_end, anchor_end)
    fail_start = max(scope_start, fail_end - timedelta(hours=24))
    if fail_end <= fail_start:
        fail_start = max(scope_start, scope_end - timedelta(hours=24))
        fail_end = scope_end

    extra_reasons: list[str] = []
    fail_args: dict[str, Any] = {
        "start": format_utc(fail_start),
        "end": format_utc(fail_end),
    }
    if source_ip:
        fail_args["source_ip"] = source_ip
    if username:
        fail_args["username"] = username

    success_args: dict[str, Any] = {
        "start": format_utc(post_start),
        "end": format_utc(scope_end),
        "require_both_ip_and_user": False,
    }
    if source_ip:
        success_args["source_ip"] = source_ip
    if username:
        success_args["username"] = username

    # Post-login FIM/useradd (550/553/554/5901/5902) intentionally omits username filter (V4 playbook alignment).
    post_args: dict[str, Any] = {
        "start": format_utc(post_start),
        "end": format_utc(scope_end),
    }

    plan: list[tuple[str, dict[str, Any]]] = [
        ("query_ssh_failures", fail_args),
        ("query_ssh_successes", success_args),
    ]
    if source_ip and username:
        hist_end = min(scope_end, anchor_end - timedelta(minutes=1))
        if target["rule_id"] != "5715" or hist_end <= scope_start:
            hist_end = min(scope_end, anchor_end)
        if hist_end <= scope_start:
            hist_end = scope_end
        plan.append((
            "query_ssh_successes",
            {
                "start": format_utc(scope_start),
                "end": format_utc(hist_end),
                "source_ip": source_ip,
                "username": username,
                "require_both_ip_and_user": True,
                "rule_ids": ["5715"],
            },
        ))
    else:
        extra_reasons.append("Q_historical_pair_30d: missing_source_ip_or_username")
    plan.append(("query_post_login_activity", post_args))

    for tool_id, args in plan:
        if req.remaining_queries() <= 0 or req.is_expired(service.now()):
            break
        try:
            service.execute_tool(req, tool_id, args)
        except InvestigationError as exc:
            extra_reasons.append(f"{tool_id}: {exc.code}")

    record = _record_from_request(
        req,
        rule_id=target["rule_id"],
        group_key=target["group_key"],
        language=language,
    )
    if extra_reasons:
        merged_reasons = list(dict.fromkeys([*record["missing_evidence_reasons"], *extra_reasons]))
        record["missing_evidence_reasons"] = merged_reasons[:8]
        record["summary_text"] = _target_summary_text(record, language)
    return record


def build_window_investigation_bundle(
    targets: list[dict[str, Any]],
    *,
    language: str = "vi",
) -> dict[str, Any]:
    """Assemble sanitized window investigation status and localized target summaries."""
    sanitized = [_sanitize_target_record(t, language=language) for t in targets]
    statuses = [t["overall_status"] for t in sanitized]
    if not statuses or all(s == "unanswered" for s in statuses):
        overall = "unanswered"
    elif all(s == "complete" and not t["unanswered_signals"] for t, s in zip(sanitized, statuses)):
        overall = "complete"
    elif any(s == "error" for s in statuses) and not any(s in {"complete", "partial"} for s in statuses):
        overall = "error"
    else:
        overall = "partial"

    receipt_count = sum(len(t["receipt_ids"]) for t in sanitized)
    unanswered_count = sum(len(t["unanswered_signals"]) for t in sanitized)
    return {
        "version": WINDOW_INVESTIGATION_VERSION,
        "status": overall,
        "language": "en" if str(language or "vi").lower().startswith("en") else "vi",
        "target_count": len(sanitized),
        "receipt_count": receipt_count,
        "unanswered_count": unanswered_count,
        "targets": sanitized,
    }


def run_window_investigation(
    cfg: dict[str, Any],
    aggregate: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
    *,
    service: InvestigationService | None = None,
    language: str = "vi",
    now_fn: Callable[[], datetime] | None = None,
) -> dict[str, Any] | None:
    """Run bounded read-only pilot investigation for window targets when enabled."""
    inv_cfg = cfg.get("investigation") or {}
    if not inv_cfg.get("enabled") and service is None:
        return None
    if not isinstance(aggregate, dict) or aggregate.get("security_test_correlation"):
        return None

    pilot_rules = inv_cfg.get("pilot_rules", DEFAULT_PILOT_RULES)
    if not isinstance(pilot_rules, (list, tuple)):
        raise ValueError("investigation.pilot_rules must be a list")
    filtered_rules = tuple(str(r) for r in pilot_rules if str(r) in DEFAULT_PILOT_RULES)
    max_targets = _validate_positive_bounded_int(
        inv_cfg.get("max_targets_per_window", 2), "max_targets_per_window", 1, MAX_INVESTIGATION_TARGETS,
    )
    max_queries = _validate_positive_bounded_int(
        inv_cfg.get("max_queries_per_target", 4), "max_queries_per_target", 1, HARD_MAX_QUERIES,
    )
    timeout_s = _validate_positive_bounded_int(
        inv_cfg.get("per_query_timeout_seconds", 10), "per_query_timeout_seconds", 1, HARD_MAX_TIMEOUT_SECONDS,
    )
    retention_days = inv_cfg.get("retention_days")
    if retention_days is not None:
        retention_days = _validate_positive_bounded_int(retention_days, "retention_days", 1, 3650)

    targets = extract_investigation_targets(
        aggregate,
        findings,
        pilot_rules=filtered_rules,
        max_targets=max_targets,
    )
    if not targets:
        return None

    svc = service if service is not None else InvestigationService(cfg, now_fn=now_fn)
    records = []
    for target in targets:
        started = perf_counter()
        record = _execute_pilot_queries(
            svc,
            target,
            max_queries=max_queries,
            timeout_s=timeout_s,
            retention_days=retention_days,
            language=language,
        )
        record["duration_ms"] = round((perf_counter() - started) * 1000, 3)  # #52
        records.append(record)
    return build_window_investigation_bundle(records, language=language)


def normalize_supplied_investigation_evidence(
    supplied: Any,
    *,
    language: str = "vi",
) -> dict[str, Any] | None:
    """Verify and normalize caller-supplied InvestigationRequest(s) or evidence bundle."""
    if supplied is None:
        return None

    items = supplied.get("targets") if isinstance(supplied, dict) and isinstance(supplied.get("targets"), list) else supplied
    if isinstance(items, (InvestigationRequest, dict)):
        items = [items]
    elif not isinstance(items, (list, tuple)):
        raise ValueError("investigation_evidence must be InvestigationRequest, dict, or sequence")

    if not items:
        return None

    records: list[dict[str, Any]] = []
    for item in items[:MAX_INVESTIGATION_TARGETS]:
        if isinstance(item, InvestigationRequest):
            records.append(_record_from_request(item, language=language))
        elif isinstance(item, dict) and isinstance(item.get("request"), InvestigationRequest):
            req = item["request"]
            records.append(
                _record_from_request(
                    req,
                    rule_id=str(item.get("rule_id") or ""),
                    group_key=str(item.get("group_key") or ""),
                    receipts=item.get("receipts"),
                    language=language,
                )
            )
        elif isinstance(item, dict):
            if "receipts" in item:
                raise InvestigationError("receipt_mismatch", "receipts require matching InvestigationRequest")
            records.append(_sanitize_target_record(item, language=language))
        else:
            raise ValueError("Unsupported item in investigation_evidence")
    return build_window_investigation_bundle(records, language=language)


def format_investigation_evidence_for_llm(
    bundle: dict[str, Any] | None,
    *,
    max_chars: int = MAX_INVESTIGATION_PROMPT_CHARS,
) -> tuple[str, bool]:
    """Render bounded trusted investigation metadata for LLM prompt without untrusted raw logs."""
    if not isinstance(bundle, dict) or not bundle.get("targets"):
        return "", False
    if max_chars < 200:
        raise ValueError("max_chars must be >= 200")

    header = (
        "Read-only investigation evidence (trusted metadata only; do NOT fabricate answers for "
        f"unknown/unanswered signals; overall={bundle['status']}):"
    )
    if len(header) > max_chars:
        return header[:max_chars], True

    lines = [header]
    current_chars = len(header)
    truncated = False
    for target in bundle["targets"]:
        sig_parts = [f"{sid}={target['signals'][sid]['answer']}" for sid in SSH_QUERY_SIGNALS]
        receipts = ",".join(target["receipt_ids"]) or "none"
        unanswered = ",".join(target["unanswered_signals"]) or "none"
        line = (
            f"- rule={target['rule_id']}; agent_id={target['agent_id'] or 'missing'}; "
            f"status={target['overall_status']}; decision={target['decision']}; "
            f"receipts={receipts}; signals=[{', '.join(sig_parts)}]; unanswered={unanswered}"
        )
        if current_chars + 1 + len(line) > max_chars:
            truncated = True
            break
        lines.append(line)
        current_chars += 1 + len(line)
    return ("\n".join(lines) if len(lines) > 1 else ""), truncated


def attach_investigation_to_findings(
    findings: list[dict[str, Any]] | None,
    bundle: dict[str, Any] | None,
) -> None:
    """Attach verified evidence summary to matching playbook findings while preserving branch_verified=False."""
    if not findings or not isinstance(bundle, dict) or not bundle.get("targets"):
        return
    by_group = {t["group_key"]: t for t in bundle["targets"] if t.get("group_key")}
    # #65 L13: fallback theo rule chỉ cho finding không có group_key và khi rule đó có đúng một target;
    # nhóm cùng rule nằm ngoài ngân sách target không được mượn receipt của nhóm khác (khác IP nguồn).
    rule_targets: dict[str, list[dict[str, Any]]] = {}
    for t in bundle["targets"]:
        if t.get("rule_id"):
            rule_targets.setdefault(str(t["rule_id"]), []).append(t)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        group_key = str(finding.get("group_key") or "")
        if group_key:
            match = by_group.get(group_key)
        else:
            candidates = rule_targets.get(str(finding.get("rule_id") or ""), [])
            match = candidates[0] if len(candidates) == 1 else None
        if match is None:
            continue
        finding["branch_verified"] = False
        finding["investigation_evidence"] = {
            "request_id": match["request_id"],
            "snapshot_sha256": match["snapshot_sha256"],
            "overall_status": match["overall_status"],
            "decision": match["decision"],
            "evidence_origin": match["evidence_origin"],
            "receipt_ids": list(match["receipt_ids"]),
            "unanswered_signals": list(match["unanswered_signals"]),
            "missing_evidence_reasons": list(match["missing_evidence_reasons"]),
            "signals": {
                sid: {"answer": info["answer"], "reason": info["reason"]}
                for sid, info in match["signals"].items()
            },
            "summary_text": match["summary_text"],
        }


def public_result_view(bundle: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return sanitized investigation evidence payload suitable for analysis results."""
    if not isinstance(bundle, dict) or not bundle.get("targets"):
        return None
    view = copy.deepcopy(bundle)
    for target in view["targets"]:
        if isinstance(target, dict):
            target.pop("duration_ms", None)  # số đo thời gian chỉ nằm ở provenance (#52)
    return view


def provenance_view(
    bundle: dict[str, Any] | None,
    *,
    prompt_chars: int,
    prompt_truncated: bool,
) -> dict[str, Any] | None:
    """Return compact audit provenance view without raw records or secrets."""
    if not isinstance(bundle, dict) or not bundle.get("targets"):
        return None
    return {
        "version": bundle["version"],
        "status": bundle["status"],
        "target_count": bundle["target_count"],
        "receipt_count": bundle["receipt_count"],
        "unanswered_count": bundle["unanswered_count"],
        "prompt_chars": int(prompt_chars),
        "prompt_truncated": bool(prompt_truncated),
        "targets": [
            {
                "rule_id": t["rule_id"],
                "group_key": t["group_key"],
                "agent_id": t["agent_id"],
                "request_id": t["request_id"],
                "snapshot_sha256": t["snapshot_sha256"],
                "overall_status": t["overall_status"],
                "decision": t["decision"],
                "receipt_ids": list(t["receipt_ids"]),
                "unanswered_signals": list(t["unanswered_signals"]),
                "missing_evidence_reasons": list(t["missing_evidence_reasons"]),
                "budget": dict(t["budget"]),
                **({"duration_ms": t["duration_ms"]} if "duration_ms" in t else {}),
            }
            for t in bundle["targets"]
        ],
    }
