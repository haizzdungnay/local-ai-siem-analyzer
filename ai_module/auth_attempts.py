"""auth_attempts.py — Đếm LẦN THỬ xác thực thất bại từ các alert (một lần thử sinh nhiều alert).

Lab 2026-12-07 S2: 6 lần SSH sai user không tồn tại sinh 5710 ×11 (Invalid user + Failed password) và
5503 ×6 (PAM) = 17 alert; cộng theo rule thì ra "12 + 6 lần thất bại" trong khi thực tế 6 lần thử.

Quy tắc (dùng chung cho window_facts và mitre_mapper):
- alert cùng nguồn cách nhau <= ATTEMPT_GAP_SECONDS (mặc định 2s) thuộc cùng một cụm; alert không có
  giờ gom vào một cụm riêng;
- trong một cụm, số lần thử = số alert của rule ÍT xuất hiện nhất trong các rule đếm được (mỗi lần thử
  sinh >= 1 alert cho MỌI rule của nó; rule nhiều alert hơn là do một lần thử sinh nhiều dòng log);
- rule tương quan/tổng hợp (5712, 5551, 2502, 5763, 5404, 5758: một alert cho nhiều lần thử) không tham gia
  phép min, chỉ hiện trong bảng phân rã; nếu cửa sổ chỉ có chúng thì dùng tất cả rule.
Giới hạn: lần thử cách nhau <= 2s (brute-force tốc độ cao, nhiều alert/giây) vẫn đếm đúng nhờ phép min
trong cụm; một rule duy nhất sinh 2 alert/lần thử mà các lần thử cách nhau > 2s sẽ bị đếm gấp đôi.
Module thuần, không I/O.
"""
from __future__ import annotations

from datetime import datetime, timezone

ATTEMPT_GAP_SECONDS = 2.0
AGGREGATE_FAILURE_RULES = frozenset({"5712", "5551", "2502", "5763", "5404", "5758"})


def _ts(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def count_attempts(entries, gap_seconds: float = ATTEMPT_GAP_SECONDS) -> dict:
    """entries: iterable (timestamp|None, rule_id[, weight]) → {attempts, alerts, by_rule, clusters, first, last}."""
    timed, untimed = [], {}
    by_rule: dict[str, int] = {}
    alerts = 0
    for entry in entries:
        stamp, rule = entry[0], str(entry[1])
        weight = int(entry[2]) if len(entry) > 2 else 1
        if weight <= 0:
            continue
        alerts += weight
        by_rule[rule] = by_rule.get(rule, 0) + weight
        moment = _ts(stamp)
        if moment is None:
            untimed[rule] = untimed.get(rule, 0) + weight
        else:
            timed.append((moment, str(stamp), rule, weight))
    timed.sort(key=lambda item: item[0])
    clusters: list[dict[str, int]] = []
    last = None
    for moment, _, rule, weight in timed:
        if last is None or (moment - last).total_seconds() > gap_seconds:
            clusters.append({})
        clusters[-1][rule] = clusters[-1].get(rule, 0) + weight
        last = moment
    if untimed:
        clusters.append(untimed)
    attempts = 0
    for cluster in clusters:
        counting = {r: n for r, n in cluster.items() if r not in AGGREGATE_FAILURE_RULES} or cluster
        attempts += min(counting.values())
    return {"attempts": attempts, "alerts": alerts, "clusters": len(clusters),
            "by_rule": dict(sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))),
            "first": timed[0][1] if timed else "", "last": timed[-1][1] if timed else ""}


def group_entries(groups, alert_rows) -> list[tuple]:
    """Nhóm (aggregate["groups"]) + hàng alert (aggregate["alerts"]) → entries cho count_attempts.

    Dùng giờ từng alert nếu có; phần count còn thiếu giờ (chế độ bucket/không có alerts) tính một cụm không giờ.
    """
    by_group: dict[str, list[str]] = {}
    for row in alert_rows or []:
        if isinstance(row, dict) and row.get("group_key"):
            by_group.setdefault(str(row["group_key"]), []).append(str(row.get("timestamp") or ""))
    entries = []
    for group in groups:
        key, rule = str(group.get("group_key", "")), str(group.get("rule_id", ""))
        stamps = [s for s in by_group.get(key, []) if s]
        count = int(group.get("count") or 0)
        entries += [(s, rule, 1) for s in stamps[:count]]
        if count > len(stamps):
            entries.append((None, rule, count - len(stamps)))
    return entries
