"""mitre_mapper.py — Gán nhãn MITRE ATT&CK bằng code deterministic từ bằng chứng field.

Lý do: nhãn tĩnh `rule.mitre.id` của Wazuh gắn theo RULE, không theo hành vi thật
(vd. 553 xóa file → T1485 Data Destruction; 5501 PAM session → T1078). LLM chép lại
nhãn đó nên báo sai. Module này quyết định nhãn từ cơ chế quan sát được trong field
(đường dẫn FIM, đếm thất bại xác thực, chuỗi tạo→xóa, nhánh playbook); LLM không quyết định.

Hai tier (KHÔNG khẳng định độc hại):
- "evidence": field cho thấy CƠ CHẾ kỹ thuật của technique (vd. file mới trong /etc/cron.d/
  → có cơ chế cron). Chưa nói ai tạo hay có ý đồ xấu.
- "hypothesis": cần xác minh thêm (vd. sudo bất thường → có thể lạm dụng sudo).
Hành vi lành tính không có cơ chế tấn công thì KHÔNG nhãn. Nhãn tĩnh bị bỏ nằm ở
"suppressed" (kèm mã lý do); rule chưa có trong bảng nằm ở "static_unmapped", không vào techniques.

Module thuần: không I/O, không gọi LLM. Bảng luật ở các hằng dưới đây để rà soát từng dòng.
"""
from __future__ import annotations

import re
from datetime import datetime

from auth_attempts import count_attempts, group_entries

MITRE_MAPPING_VERSION = "mitre-evidence-v1"

EVIDENCE, HYPOTHESIS = "evidence", "hypothesis"
_MAX_EVIDENCE_CHARS = 200
_MAX_GROUP_KEYS = 50

# Tên ngắn để hiển thị (chỉ các ID mapper có thể phát ra + vài nhãn tĩnh thường gặp).
TECHNIQUE_NAMES = {
    "T1021": "Remote Services", "T1021.004": "SSH",
    "T1037.004": "RC Scripts",
    "T1053.003": "Cron", "T1053.006": "Systemd Timers",
    "T1059": "Command and Scripting Interpreter", "T1059.004": "Unix Shell", "T1059.007": "JavaScript",
    "T1070.002": "Clear Linux or Mac System Logs", "T1070.004": "File Deletion",
    "T1078": "Valid Accounts",
    "T1098": "Account Manipulation", "T1098.004": "SSH Authorized Keys",
    "T1098.007": "Additional Local or Cloud Groups",
    "T1110": "Brute Force", "T1110.001": "Password Guessing", "T1110.003": "Password Spraying",
    "T1136.001": "Local Account",
    "T1190": "Exploit Public-Facing Application",
    "T1485": "Data Destruction",
    "T1531": "Account Access Removal",
    "T1543.002": "Systemd Service",
    "T1546.004": "Unix Shell Configuration Modification",
    "T1548.001": "Setuid and Setgid", "T1548.003": "Sudo and Sudo Caching",
    "T1554": "Compromise Host Software Binary",
    "T1556.003": "Pluggable Authentication Modules",
    "T1562.001": "Disable or Modify Tools",
    "T1565.001": "Stored Data Manipulation",
    "T1574.006": "Dynamic Linker Hijacking",
    "T1595.002": "Vulnerability Scanning",
}

# --- Bảng A: đường dẫn FIM → technique -------------------------------------------------
# (mã path, regex neo chặt trên path đã chuẩn hóa, technique, tier). Khớp luật đầu tiên.
_SYSTEMD_DIRS = r"(?:/etc/systemd/(?:system|user)|/(?:usr/)?lib/systemd/system|/[^/]+(?:/[^/]+)?/\.config/systemd/user)"
FIM_PATH_RULES = (
    ("cron", r"^(?:/etc/crontab|/etc/cron\.d/.+|/etc/cron\.(?:hourly|daily|weekly|monthly)/.+|/var/spool/cron/.+)$",
     "T1053.003", EVIDENCE),
    ("systemd_timer", rf"^{_SYSTEMD_DIRS}/.+\.timer$", "T1053.006", EVIDENCE),
    ("systemd_service", rf"^{_SYSTEMD_DIRS}/(?:.+\.service|.+\.service\.d/.+\.conf)$", "T1543.002", EVIDENCE),
    ("sudoers", r"^(?:/etc/sudoers|/etc/sudoers\.d/.+)$", "T1548.003", EVIDENCE),
    ("authorized_keys", r"(?:^|/)authorized_keys2?$", "T1098.004", EVIDENCE),
    ("ld_preload", r"^(?:/etc/ld\.so\.preload|/etc/ld\.so\.conf(?:\.d/.+)?)$", "T1574.006", EVIDENCE),
    ("pam", r"^(?:/etc/pam\.d/.+|/(?:usr/)?lib/(?:x86_64-linux-gnu/)?security/pam_[^/]+)$", "T1556.003", EVIDENCE),
    ("shell_profile",
     r"^(?:/etc/profile(?:\.d/.+)?|/etc/bash\.bashrc|(?:/root|/home/[^/]+)/\.(?:bashrc|bash_profile|profile))$",
     "T1546.004", EVIDENCE),
    ("rc_script", r"^(?:/etc/rc\.local|/etc/init\.d/.+|/etc/rc[0-6S]\.d/.+)$", "T1037.004", EVIDENCE),
    ("account_db", r"^/etc/(?:passwd|shadow)$", "T1098", HYPOTHESIS),
    ("group_db", r"^/etc/(?:group|gshadow)$", "T1098.007", HYPOTHESIS),
)
FIM_PATH_RULES = tuple((name, re.compile(rx), tid, tier) for name, rx, tid, tier in FIM_PATH_RULES)
# Binary hệ thống: chỉ xét với 550 (sửa), bỏ nếu cửa sổ có rule cài/cập nhật gói.
_BINARY_PATH_RE = re.compile(r"^/(?:usr/(?:local/)?)?s?bin/.+$")
_PACKAGE_RULE_IDS = frozenset({"2902", "2903", "2904"})
# Hậu tố tạm của trình soạn thảo / dpkg không làm đổi ý nghĩa path.
_PATH_SUFFIX_RE = re.compile(r"(?:\.dpkg-(?:new|old|tmp|dist)|~|\.swp)$")
# File tạm/khóa/backup: tạo rồi xóa là hoạt động bình thường (shadow-utils, editor, dpkg), KHÔNG phải
# xóa dấu vết (T1070.004). Kiểm trên path GỐC (trước _norm_path, vì _norm_path bỏ ~ .swp .dpkg-*).
_TRANSIENT_PATH_RE = re.compile(r"(?:\.lock|\.swp|\.swx|~|\.tmp|\.dpkg-[\w.]+|\+|-)$")
TRANSIENT_REASON = "transient_lock_file"
PERMISSION_ONLY_REASON = "permission_only_change"

# --- Bảng C/D: rule → hành vi ----------------------------------------------------------
AUTH_FAIL_RULES = frozenset({"5503", "5760", "5710", "5716"})
BRUTEFORCE_CORRELATION_RULES = frozenset({"5712", "5720", "5551", "2502", "40111", "40112", "100121"})
BRUTEFORCE_THRESHOLD = 5               # tổng thất bại cùng nguồn → evidence
PASSWORD_SPRAY_MIN_USERS = 3
MASS_DELETE_MIN_ALERTS, MASS_DELETE_MIN_PATHS = 50, 20
SUDO_MEDIUM_PLUS = frozenset({"medium", "high", "critical"})
WEB_RULES = frozenset({"31151", "31101", "31105", "31103", "31106"})
VULN_DETECTOR_RULES = frozenset({"23502", "23503", "23504", "23505"})
USER_ADDED_RULES = frozenset({"5902", "2961"})

# Rule có trong bảng nhưng KHÔNG có nhãn: lý do bỏ nhãn tĩnh (nếu rule có nhãn tĩnh).
NO_LABEL_RULE_REASONS = {
    "5501": "pam_session_not_login", "5502": "pam_session_not_login",
    "5901": "group_added_no_technique",
    "100130": "admin_account_removal",
    **{rule: "vulnerability_detector_no_technique" for rule in VULN_DETECTOR_RULES},
    **{rule: "package_event_no_technique" for rule in _PACKAGE_RULE_IDS},
}
# Lý do mặc định cho nhãn tĩnh bị bỏ của rule có logic điều kiện (khi điều kiện không thỏa).
DEFAULT_DROP_REASONS = {
    "550": "generic_fim_change", "554": "generic_fim_change", "553": "single_deletion_no_context",
    "5402": "routine_sudo", "5403": "routine_sudo", "5715": "login_without_attack_context",
    "5503": "failure_not_remote_service_use", "5760": "failure_not_remote_service_use",
    "5710": "failure_not_remote_service_use", "5716": "failure_not_remote_service_use",
    "40112": "login_without_attack_context",
}
HANDLED_RULES = frozenset(
    {"550", "553", "554", "5402", "5403", "5715", "506", "5901", "5902", "2961", "100130"}
    | AUTH_FAIL_RULES | BRUTEFORCE_CORRELATION_RULES | WEB_RULES | VULN_DETECTOR_RULES
    | _PACKAGE_RULE_IDS | {"5501", "5502"}
)


def _norm_path(path) -> str:
    text = str(path or "").strip().replace("\x00", "")
    while True:
        stripped = _PATH_SUFFIX_RE.sub("", text)
        if stripped == text:
            return text
        text = stripped


def is_transient_path(path) -> bool:
    """File khóa/tạm/backup (.lock .swp ~ .tmp .dpkg-* + -), kể cả `/etc/**/*.lock`."""
    return bool(_TRANSIENT_PATH_RE.search(str(path or "").strip()))


def classify_fim_path(path) -> tuple[str, str, str] | None:
    """path → (mã path, technique, tier) hoặc None khi không có cơ chế tấn công."""
    normalized = _norm_path(path)
    for name, regex, technique, tier in FIM_PATH_RULES:
        if regex.search(normalized):
            return name, technique, tier
    return None


def _parse_time(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _before(earlier, later) -> bool | None:
    """True/False nếu so được thứ tự hai mốc thời gian; None nếu thiếu/không so được."""
    a, b = _parse_time(earlier), _parse_time(later)
    if a is None or b is None or (a.tzinfo is None) != (b.tzinfo is None):
        return None
    return a < b


def normalize_ids(value) -> list[str]:
    """Nhãn tĩnh (scalar hoặc list) → danh sách ID hợp lệ, giữ thứ tự."""
    items = value if isinstance(value, list) else [value]
    return list(dict.fromkeys(i.strip() for i in items
                              if isinstance(i, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", i.strip())))


def _static_ids(group: dict) -> list[str]:
    ids = []
    sets = group.get("mitre_sets")
    candidates = [i for s in sets for i in s] if isinstance(sets, list) else []
    candidates += group.get("mitre") if isinstance(group.get("mitre"), list) else []
    for item in candidates:
        if isinstance(item, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", item.strip()):
            ids.append(item.strip())
    return list(dict.fromkeys(ids))


def _has_suid_bit(perm) -> bool:
    perm = str(perm or "")
    return bool(re.fullmatch(r"[r-][w-][sS][r-][w-][xsS-][r-][w-][xtT-]|[r-][w-][xsS-][r-][w-][sS][r-][w-][xtT-]", perm))


_CONTENT_ATTRS = frozenset({"md5", "sha1", "sha256", "size", "checksum", "hash"})


def _permission_only(group: dict, samples: list[dict]) -> bool:
    """True khi changed_attributes cho thấy KHÔNG có thay đổi nội dung (chỉ perm/owner/...); thiếu thông tin → False."""
    attrs: set[str] = set()
    for item in [group, *samples]:
        raw = item.get("syscheck_changed")
        raw = ",".join(map(str, raw)) if isinstance(raw, (list, tuple)) else str(raw or "")
        attrs |= {a for a in re.split(r"[,\s;]+", raw.lower()) if a}
    if not attrs:
        return False
    return not any(a in _CONTENT_ATTRS or a.startswith("sha") for a in attrs)


def _samples(group: dict) -> list[dict]:
    return [s for s in group.get("playbook_samples") or [] if isinstance(s, dict)]


class _Collector:
    """Gom ứng viên technique, gộp theo ID (tier cao hơn thắng) và theo dõi nhóm sở hữu."""

    def __init__(self):
        self.items: list[dict] = []

    def add(self, technique, tier, basis, rule_ids, group_keys, evidence="", owner=None):
        self.items.append({
            "id": technique, "tier": tier, "basis": basis,
            "rule_ids": [str(r) for r in rule_ids], "group_keys": [str(k) for k in group_keys if k],
            "evidence": re.sub(r"[\x00-\x1f\x7f]+", " ", str(evidence))[:_MAX_EVIDENCE_CHARS],
            "_owners": {owner} if owner is not None else set(),
        })

    def owned_ids(self, index: int) -> set[str]:
        return {item["id"] for item in self.items if index in item["_owners"]}

    def merged(self) -> list[dict]:
        merged: dict[str, dict] = {}
        for item in self.items:
            current = merged.get(item["id"])
            if current is None:
                merged[item["id"]] = {**item, "rule_ids": list(item["rule_ids"]),
                                      "group_keys": list(item["group_keys"]), "_bases": [item["basis"]],
                                      "_evidence": [item["evidence"]] if item["evidence"] else []}
                continue
            if item["tier"] == EVIDENCE and current["tier"] != EVIDENCE:
                current["tier"] = EVIDENCE
                current["_bases"].insert(0, item["basis"])
            else:
                current["_bases"].append(item["basis"])
            current["rule_ids"] += item["rule_ids"]
            current["group_keys"] += item["group_keys"]
            if item["evidence"]:
                current["_evidence"].append(item["evidence"])
        output = []
        for technique, item in merged.items():
            evidence = "; ".join(dict.fromkeys(item["_evidence"]))[:_MAX_EVIDENCE_CHARS]
            output.append({
                "id": technique, "name": TECHNIQUE_NAMES.get(technique, ""), "tier": item["tier"],
                "basis": ",".join(dict.fromkeys(item["_bases"]))[:120],
                "rule_ids": sorted(set(item["rule_ids"]), key=lambda r: (not r.isdigit(), int(r) if r.isdigit() else 0, r)),
                "group_keys": sorted(set(item["group_keys"]))[:_MAX_GROUP_KEYS],
                "evidence": evidence,
            })
        output.sort(key=lambda t: (t["tier"] != EVIDENCE, t["id"]))
        return output


def _dedupe(rows: list[dict]) -> list[dict]:
    seen, output = set(), []
    for row in rows:
        marker = tuple(sorted(row.items()))
        if marker not in seen:
            seen.add(marker)
            output.append(row)
    return output


def map_window_mitre(aggregate: dict, findings: list[dict] | None = None) -> dict:
    """Nhãn MITRE cho cả cửa sổ: aggregate (aggregate_alerts / aggregate_rule_buckets) + findings playbook.

    Trả {"version", "techniques", "suppressed", "static_unmapped"}; xem docstring module.
    """
    groups = [g for g in (aggregate or {}).get("groups", []) if isinstance(g, dict)]
    finding_by_key = {}
    for finding in findings or []:
        if isinstance(finding, dict) and finding.get("group_key"):
            finding_by_key.setdefault(str(finding["group_key"]), finding)
    rules_in_window = {str(g.get("rule_id", "")) for g in groups}
    package_update = bool(rules_in_window & _PACKAGE_RULE_IDS)
    collector = _Collector()
    extra_suppressed: list[dict] = []
    reason_override: dict[int, str] = {}     # chỉ số nhóm → lý do bỏ nhãn tĩnh khác mặc định
    key_of = lambda g: str(g.get("group_key", ""))  # noqa: E731

    # Bối cảnh cửa sổ: nhóm tạo/sửa theo path, xóa theo path, thất bại xác thực theo nguồn.
    created_or_modified: dict[str, list[dict]] = {}
    transient_created: dict[str, list[dict]] = {}
    deleted_paths, deletion_count = set(), 0
    for group in groups:
        rule, path = str(group.get("rule_id", "")), _norm_path(group.get("syscheck_path"))
        if rule in {"550", "554"} and path:
            transient = is_transient_path(group.get("syscheck_path"))
            (transient_created if transient else created_or_modified).setdefault(path, []).append(group)
        elif rule == "553":
            deletion_count += int(group.get("count") or 0)
            if path:
                deleted_paths.add(path)

    def source_key(group):
        return str(group.get("source_ip") or "") or (f"agent:{group.get('agent')}" if group.get("agent") else "")

    fail_total: dict[str, int] = {}      # số LẦN THỬ (không phải số alert), xem auth_attempts
    fail_groups: dict[str, list[dict]] = {}
    fail_users: dict[str, set] = {}
    brute_sources: dict[str, list[dict]] = {}       # nguồn có brute-force evidence → nhóm làm chứng
    for group in groups:
        rule, key = str(group.get("rule_id", "")), source_key(group)
        if rule in AUTH_FAIL_RULES and key:
            fail_groups.setdefault(key, []).append(group)
            if rule == "5710":
                users = {str(s.get("srcuser") or "") for s in _samples(group)} | {str(group.get("srcuser") or "")}
                fail_users.setdefault(key, set()).update(u for u in users if u)
        elif rule in BRUTEFORCE_CORRELATION_RULES and rule != "40112" and group.get("source_ip"):
            brute_sources.setdefault(str(group["source_ip"]), []).append(group)
    alert_rows = (aggregate or {}).get("alerts")
    for key, key_groups in fail_groups.items():
        fail_total[key] = count_attempts(group_entries(key_groups, alert_rows))["attempts"]
    for key, total in fail_total.items():
        if total >= BRUTEFORCE_THRESHOLD and not key.startswith("agent:"):
            brute_sources.setdefault(key, []).extend(fail_groups[key])

    def brute_before(source, group) -> bool:
        witnesses = brute_sources.get(source) or []
        if not witnesses:
            return False
        orders = [_before(w.get("first_seen"), group.get("last_seen")) for w in witnesses]
        return any(o is not False for o in orders)       # None (thiếu giờ) vẫn chấp nhận

    def add_path_labels(group, index, path, rule, base_rules):
        hit = classify_fim_path(path)
        if hit:
            name, technique, tier = hit
            collector.add(technique, tier, f"fim_path:{name}", base_rules, [key_of(group)], _norm_path(path), index)
            if name == "account_db" and rules_in_window & USER_ADDED_RULES:
                collector.add("T1136.001", EVIDENCE, "user_added", base_rules, [key_of(group)],
                              _norm_path(path), index)
        return hit

    for index, group in enumerate(groups):
        rule, gkey = str(group.get("rule_id", "")), key_of(group)
        path = str(group.get("syscheck_path") or "")
        samples = _samples(group)
        if rule in {"550", "554"}:
            if not path:
                if rule == "554":
                    reason_override[index] = "no_path_field"
            else:
                hit = add_path_labels(group, index, path, rule, [rule])
                if rule == "550" and not hit and _BINARY_PATH_RE.match(_norm_path(path)):
                    if package_update:
                        extra_suppressed.append({"id": "T1554", "rule_id": rule, "reason": "package_update"})
                        reason_override[index] = "package_update"
                    elif _permission_only(group, samples):
                        extra_suppressed.append({"id": "T1554", "rule_id": rule, "reason": PERMISSION_ONLY_REASON})
                        reason_override[index] = PERMISSION_ONLY_REASON
                    else:
                        collector.add("T1554", HYPOTHESIS, "fim_path:system_binary", [rule], [gkey],
                                      _norm_path(path), index)
                finding = finding_by_key.get(gkey) or {}
                suid_signal = ((finding.get("signals") or {}).get("S_suid_sgid_added") or {}).get("answer") == "yes"
                after = [group.get("perm_after")] + [s.get("perm_after") for s in samples]
                before = [group.get("perm_before")] + [s.get("perm_before") for s in samples]
                suid_perm = any(_has_suid_bit(p) for p in after if p) and (
                    rule == "554" or (any(before) and not any(_has_suid_bit(p) for p in before if p)))
                if (rule == "550" and suid_signal) or suid_perm:
                    collector.add("T1548.001", EVIDENCE, "suid_sgid_added", [rule], [gkey],
                                  _norm_path(path), index)
        elif rule == "553":
            normalized = _norm_path(path)
            transient = is_transient_path(path)
            priors = created_or_modified.get(normalized, []) if normalized and not transient else []
            sequenced = [p for p in priors if _before(p.get("first_seen"), group.get("last_seen")) is True]
            if transient:
                reason_override[index] = TRANSIENT_REASON
                if any(_before(p.get("first_seen"), group.get("last_seen")) is True
                       for p in transient_created.get(normalized, [])):
                    extra_suppressed.append({"id": "T1070.004", "rule_id": rule, "reason": TRANSIENT_REASON})
            if sequenced:
                supporters = sorted({str(p.get("rule_id")) for p in sequenced} | {"553"})
                keys = [gkey] + [key_of(p) for p in sequenced]
                collector.add("T1070.004", EVIDENCE, "sequence:create_then_delete", supporters, keys,
                              normalized, index)
                add_path_labels(group, index, path, rule, supporters)
            if normalized.startswith("/var/log/"):
                collector.add("T1070.002", EVIDENCE, "fim_path:var_log_deleted", [rule], [gkey], normalized, index)
        elif rule in AUTH_FAIL_RULES:
            key = source_key(group)
            if key:
                total = fail_total[key]
                if total >= BRUTEFORCE_THRESHOLD:
                    collector.add("T1110.001", EVIDENCE, "auth_failures>=5", [rule], [gkey],
                                  f"auth_failures={total}", index)
                else:
                    collector.add("T1110.001", HYPOTHESIS, "auth_failures<5", [rule], [gkey],
                                  f"auth_failures={total}", index)
                if rule == "5710" and len(fail_users.get(key, ())) >= PASSWORD_SPRAY_MIN_USERS:
                    collector.add("T1110.003", HYPOTHESIS, "distinct_users>=3", [rule], [gkey],
                                  f"distinct_users={len(fail_users[key])}", index)
        elif rule in BRUTEFORCE_CORRELATION_RULES:
            technique = "T1110.001" if "T1110.001" in _static_ids(group) else "T1110"
            collector.add(technique, EVIDENCE, f"correlation_rule:{rule}", [rule], [gkey],
                          f"count={int(group.get('count') or 0)}", index)
            if rule == "40112":
                # Rule Wazuh "nhiều lỗi rồi thành công"; T1021.004 chỉ khi field cho thấy SSH.
                collector.add("T1078", HYPOTHESIS, "success_after_bruteforce", [rule], [gkey],
                              f"count={int(group.get('count') or 0)}", index)
                text = f"{group.get('description', '')} {group.get('sample_log', '')}".lower()
                if re.search(r"\bssh", text):
                    collector.add("T1021.004", EVIDENCE, "ssh_login_after_failures", [rule], [gkey], "", index)
        elif rule == "5715":
            source = str(group.get("source_ip") or "")
            if source and brute_before(source, group):
                witnesses = brute_sources[source]
                supporters = sorted({rule} | {str(w.get("rule_id")) for w in witnesses})
                keys = [gkey] + [key_of(w) for w in witnesses]
                collector.add("T1078", HYPOTHESIS, "success_after_bruteforce", supporters, keys,
                              "ssh_success_after_failures", index)
                collector.add("T1021.004", EVIDENCE, "ssh_login_after_failures", supporters, keys, "", index)
        elif rule in {"5402", "5403"}:          # 5403 = sudo lần đầu, cùng playbook 5402 (#51)
            finding = finding_by_key.get(gkey)
            if finding and str(finding.get("branch_severity")) in SUDO_MEDIUM_PLUS:
                collector.add("T1548.003", HYPOTHESIS, f"playbook:{finding.get('branch_id')}", [rule], [gkey],
                              f"branch={finding.get('branch_id')}", index)
                if ((finding.get("signals") or {}).get("S_root_shell") or {}).get("answer") == "yes":
                    collector.add("T1059.004", EVIDENCE, "sudo_shell", [rule], [gkey], "S_root_shell=yes", index)
        elif rule == "5902":
            collector.add("T1136.001", EVIDENCE, "user_added", [rule], [gkey], f"count={int(group.get('count') or 0)}", index)
        elif rule == "2961":
            collector.add("T1098", HYPOTHESIS, "account_modified", [rule], [gkey], f"count={int(group.get('count') or 0)}", index)
        elif rule == "506":
            collector.add("T1562.001", HYPOTHESIS, "agent_stopped", [rule], [gkey], "", index)
        elif rule in WEB_RULES:
            for technique in _static_ids(group):
                collector.add(technique, HYPOTHESIS, "web_rule_static", [rule], [gkey], "", index)

    # 553 hàng loạt: chỉ khi đủ số alert VÀ số path khác nhau (một rm lẻ không phải Data Destruction).
    if deletion_count >= MASS_DELETE_MIN_ALERTS and len(deleted_paths) >= MASS_DELETE_MIN_PATHS:
        keys = [key_of(g) for g in groups if str(g.get("rule_id")) == "553"]
        collector.add("T1485", HYPOTHESIS, "mass_deletion", ["553"], keys,
                      f"deletions={deletion_count}; paths={len(deleted_paths)}",
                      next(i for i, g in enumerate(groups) if str(g.get("rule_id")) == "553"))

    techniques = collector.merged()
    suppressed, unmapped = [], []
    for index, group in enumerate(groups):
        rule = str(group.get("rule_id", ""))
        owned = collector.owned_ids(index)
        for technique in _static_ids(group):
            if rule in HANDLED_RULES:
                if technique in owned:
                    continue
                reason = (reason_override.get(index) or DEFAULT_DROP_REASONS.get(rule)
                          or NO_LABEL_RULE_REASONS.get(rule) or "no_mechanism_in_fields")
                suppressed.append({"id": technique, "rule_id": rule, "reason": reason})
            else:
                unmapped.append({"id": technique, "rule_id": rule})
    suppressed.extend(extra_suppressed)
    return {
        "version": MITRE_MAPPING_VERSION,
        "techniques": techniques,
        "suppressed": _dedupe(suppressed),
        "static_unmapped": _dedupe(unmapped),
    }


def _field(fields: dict, dotted: str):
    """Đọc field dạng phẳng "a.b" (extractor) hoặc lồng nhau (raw alert Wazuh)."""
    if dotted in fields:
        return fields[dotted]
    node = fields
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _group_from_alert(fields: dict) -> dict:
    mitre = _field(fields, "rule.mitre.id")
    mitre = mitre if isinstance(mitre, list) else [mitre]
    ids = [m for m in mitre if isinstance(m, str)]
    text = lambda name: str(_field(fields, name) or "")  # noqa: E731
    group = {
        "group_key": "alert", "count": 1, "rule_id": text("rule.id"),
        "description": text("rule.description"), "mitre": ids, "mitre_sets": [ids],
        "agent": text("agent.name") or text("agent.id"), "agent_id": text("agent.id"),
        "source_ip": text("data.srcip"), "syscheck_path": text("syscheck.path"),
        "srcuser": text("data.srcuser"), "dstuser": text("data.dstuser"),
        "first_seen": text("timestamp"), "last_seen": text("timestamp"),
        "sample_log": text("full_log"), "sample_timestamp": text("timestamp"),
        "perm_after": text("syscheck.perm_after"), "perm_before": text("syscheck.perm_before"),
        "command": text("data.command"), "syscheck_diff": text("syscheck.diff"),
        "syscheck_changed": ",".join(map(str, _field(fields, "syscheck.changed_attributes")))
        if isinstance(_field(fields, "syscheck.changed_attributes"), list)
        else text("syscheck.changed_attributes"),
    }
    return group


def map_alert_mitre(alert_fields: dict, findings: list[dict] | None = None) -> dict:
    """Đường 1 alert: dựng aggregate 1 nhóm rồi dùng cùng logic với cửa sổ.

    Không truyền findings thì tự chạy playbook code-only (regex, không LLM) cho alert này.
    """
    group = _group_from_alert(alert_fields if isinstance(alert_fields, dict) else {})
    aggregate = {"groups": [group]}
    if findings is None and group["rule_id"]:
        try:
            from playbooks import get_playbook, window_playbook_findings
            findings = window_playbook_findings(aggregate, get_playbook, "en")
        except Exception:        # playbook lỗi/thiếu không được làm hỏng việc gán nhãn
            findings = None
    return map_window_mitre(aggregate, findings)


def group_mitre_labels(mapping: dict) -> dict[str, str]:
    """group_key → "T1053.003,T1548.003?" (dấu ? = hypothesis) cho prompt cửa sổ."""
    labels: dict[str, list[str]] = {}
    for technique in mapping.get("techniques", []):
        mark = "" if technique["tier"] == EVIDENCE else "?"
        for key in technique.get("group_keys", []):
            labels.setdefault(key, []).append(f"{technique['id']}{mark}")
    return {key: ",".join(sorted(values)) for key, values in labels.items()}


def apply_mapping(result: dict, mapping: dict) -> tuple[dict, list[str]]:
    """Ghi đè mitre của kết quả bằng nhãn đã map; trả (result mới, mitre LLM gốc)."""
    raw = result.get("mitre")
    raw = list(raw) if isinstance(raw, list) else ([raw] if raw else [])
    techniques = mapping["techniques"]
    return {**result, "mitre": [t["id"] for t in techniques], "mitre_details": techniques}, raw


def mapping_provenance(mapping: dict) -> dict:
    return {"version": mapping["version"], "suppressed": mapping["suppressed"],
            "static_unmapped": mapping["static_unmapped"]}


def format_mitre_details(analysis, language: str = "vi") -> list[str]:
    """mitre_details → dòng hiển thị; rỗng nếu analysis không có mitre_details (dùng danh sách cũ)."""
    details = analysis.get("mitre_details") if isinstance(analysis, dict) else None
    if not isinstance(details, list):
        return []
    english = str(language).lower().startswith("en")
    lines = []
    for item in details:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        head = f"{item['id']} {item.get('name') or TECHNIQUE_NAMES.get(item['id'], '')}".strip()
        if item.get("tier") == EVIDENCE:
            label = "evidence" if english else "bằng chứng"
            tail = f" [{label}: {item['evidence']}]" if item.get("evidence") else f" [{label}]"
        else:
            tail = f" [{'hypothesis' if english else 'giả thuyết'}]"
        lines.append(head + tail)
    return lines
