"""Kiểm tra code-only: LLM khẳng định leo thang đặc quyền đã xác nhận trong khi nhánh playbook chưa xác minh.

Chỉ sinh cảnh báo (provenance); không sửa summary/severity. Heuristic từ khóa Việt + Anh,
có thể bỏ sót cách diễn đạt khác (ví dụ "kiểm soát máy").
"""
import re
import unicodedata

# su lên root thành công (5303/5304): bằng chứng thành công; 5402/5715 có thể là actor khác nên không tính.
SUCCESS_EVIDENCE_RULE_IDS = frozenset({"5303", "5304"})
MAX_CLAUSE_CHARS = 200

# Kết quả theo định nghĩa rule Wazuh stock (0095-sshd, 0085-pam, 0020-syslog, 0100-sudo/su rules).
# Verified against live Wazuh 4.9 ruleset 2026-11-28 (lab SIEM); mô tả 2501 bị cắt trong output kiểm tra,
# giả định 'User authentication failure'. Chỉ giữ id chắc chắn; id không có trong bảng thì không được suy ra kết quả.
FAILURE_RULE_IDS = frozenset({
    "2501", "2502",                       # syslog: authentication failure / sai mật khẩu nhiều lần
    "5301", "5302",                       # su: sai mật khẩu
    "5401", "5404",                       # sudo: sai mật khẩu / 3 lần sai
    "5503", "5551",                       # PAM: đăng nhập thất bại / nhiều lần
    "5710", "5712", "5716",               # sshd: user không tồn tại, brute force, xác thực thất bại
    "5758", "5760", "5763",               # sshd: vượt số lần thử, xác thực thất bại, brute force
})
SUCCESS_RULE_IDS = frozenset({
    "5303", "5304",                       # su thành công (lên root / user khác)
    "5402", "5403", "5407",               # sudo thành công
    "5501",                               # PAM: session opened
    "5715",                               # sshd: xác thực thành công
})
# 40112 "Multiple authentication failures followed by a success": không phải thành công đơn thuần
# (có thể là brute force thành công). Không nằm trong FAILURE_RULE_IDS nên contradiction_check
# không cắm cờ từ "thành công" gắn với 40112.
SUCCESS_AFTER_FAILURES_RULE_IDS = frozenset({"40112"})

_FLAGS = re.IGNORECASE
# "." và "," nằm giữa hai chữ số (IPv4 "198.51.100.1", số thập phân "1.5"/"22,53") không phải ranh giới câu (#50).
_SPLIT = re.compile(r"(?<!\d)[.,]|[.,](?!\d)|[;\n!?]|\b(?:nhưng|tuy nhiên|but|however)\b", _FLAGS)
_TOPIC = re.compile(r"leo thang|nâng quyền|quyền root|lên root|privilege escalation|\broot\b", _FLAGS)
_ASSERT = re.compile(
    r"đã xác nhận|xác nhận|thành công|đã giành|đã chiếm|confirmed|successful(?:ly)?|succeeded", _FLAGS)
_HEDGE = re.compile(
    r"\bnghi\b|nghi ngờ|có thể|dấu hiệu|\bthử\b|cố gắng|cần xác minh|chưa xác minh|"
    r"possible|possibly|attempt(?:ed|s)?|suspected|potential", _FLAGS)
_NEG = re.compile(r"^(?:không|chưa|not|no|never|un)$", _FLAGS)
_FAILURE = re.compile(
    r"không\s+thành\s+công|thất bại|failed|unsuccessful|authentication failure", _FLAGS)
_ABSENCE = re.compile(
    r"không phát hiện|chưa phát hiện|không thấy|chưa thấy|không ghi nhận|chưa ghi nhận|"
    r"không có bằng chứng|chưa có bằng chứng|không có dấu vết|no evidence|not observed|"
    r"not detected|no sign", _FLAGS)
_WORD = re.compile(r"\w+")
# Rule sudo thành công (5402/5403/5407) mô tả đúng "sudo thực thi lệnh root"; câu chỉ mô tả
# việc đó (không có từ leo thang/chiếm quyền) không phải khẳng định leo thang.
SUDO_EVIDENCE_RULE_IDS = frozenset({"5402", "5403", "5407"})
_SUDO = re.compile(r"\bsudo\b", _FLAGS)
_ESCALATION = re.compile(
    r"leo thang|nâng quyền|chiếm quyền|privilege escalation|escalat|compromis|gained|obtained|took control",
    _FLAGS)
# 5715 với data.dstuser=root là bằng chứng root đăng nhập SSH thành công: câu chỉ mô tả việc đó (không có từ
# leo thang/chiếm quyền) là quan sát có căn cứ, không phải khẳng định leo thang (#51, held-out H04).
SSH_LOGIN_EVIDENCE_RULE_IDS = frozenset({"5715"})
_SSH_LOGIN = re.compile(
    r"\bssh\b|đăng nhập|\blog(?:ged)?[- ]?in\b|\bsign(?:ed)?[- ]in\b|\baccepted\b", _FLAGS)


def _negated(clause: str, match: re.Match) -> bool:
    """Phủ định chỉ tính khi nằm trong 2 từ ngay trước cụm ASSERT."""
    previous = _WORD.findall(clause[:match.start()])[-2:]
    return any(_NEG.match(token) for token in previous)


def _clause_texts(text: str):
    text = unicodedata.normalize("NFC", text)
    return [part.strip() for part in _SPLIT.split(text) if part and part.strip()]


def _ssh_root_login_evidence(aggregate: dict) -> bool:
    return any(str(g.get("rule_id")) in SSH_LOGIN_EVIDENCE_RULE_IDS and str(g.get("dstuser") or "").strip() == "root"
               for g in (aggregate or {}).get("groups", []) if isinstance(g, dict))


def find_overclaims(text: str, sudo_evidence: bool = False, ssh_root_login_evidence: bool = False) -> dict:
    overclaims, failures = [], []
    if not isinstance(text, str):
        return {"overclaims": overclaims, "failure_mentions": failures}
    for clause in _clause_texts(text):
        if not _TOPIC.search(clause):
            continue
        if _FAILURE.search(clause):
            failures.append(clause[:MAX_CLAUSE_CHARS])
            continue
        if sudo_evidence and _SUDO.search(clause) and not _ESCALATION.search(clause):
            continue
        if ssh_root_login_evidence and _SSH_LOGIN.search(clause) and not _ESCALATION.search(clause):
            continue
        asserts = list(_ASSERT.finditer(clause))
        if not asserts or _HEDGE.search(clause):
            continue
        # Cụm "không có bằng chứng..." trước ASSERT: phủ định tầm xa, không phải khẳng định.
        if _ABSENCE.search(clause[:asserts[0].start()]):
            continue
        if any(_negated(clause, m) for m in asserts):
            continue
        overclaims.append(clause[:MAX_CLAUSE_CHARS])
    return {"overclaims": overclaims, "failure_mentions": failures}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def analysis_texts(result: dict):
    for key in ("summary", "key_findings", "assessment_basis"):
        yield from _strings(result.get(key))


def overclaim_check(result: dict, findings: list, aggregate: dict) -> dict:
    """Trả provenance["overclaim_check"]; status: not_applicable | skipped_success_evidence | clean | flagged."""
    out = {"status": "not_applicable", "overclaims": [], "failure_mentions": []}
    findings = findings or []
    if (not any(f.get("branch_id") != "B_unknown" for f in findings)
            or any(f.get("branch_verified") is True for f in findings)):
        return out
    if any(str(g.get("rule_id")) in SUCCESS_EVIDENCE_RULE_IDS for g in aggregate.get("groups", [])):
        out["status"] = "skipped_success_evidence"
        return out
    sudo_evidence = any(str(g.get("rule_id")) in SUDO_EVIDENCE_RULE_IDS for g in aggregate.get("groups", []))
    ssh_root_login = _ssh_root_login_evidence(aggregate)
    for text in analysis_texts(result):
        found = find_overclaims(text, sudo_evidence=sudo_evidence, ssh_root_login_evidence=ssh_root_login)
        out["overclaims"].extend(found["overclaims"])
        out["failure_mentions"].extend(found["failure_mentions"])
    out["status"] = "flagged" if out["overclaims"] else "clean"
    return out


# Mâu thuẫn kết quả: câu nói "thành công" nhưng trích dẫn rule thất bại. Chỉ cảnh báo.
_CONTRA_SPLIT = re.compile(r"\.(?=\s|$)|[;\n!?]|\b(?:nhưng|tuy nhiên|but|however)\b", _FLAGS)
_SUCCESS_WORD = re.compile(
    r"thành\s+công|đăng nhập được|successful(?:ly)?|succeeded|accepted", _FLAGS)
_RULE_CITE = re.compile(r"(?<![\w.])(\d{4,6})(?![\w]|\.\d)")


_PAREN = re.compile(r"\([^()]*\)")
_CITE_GAP = re.compile(r"^[\s,/]*(?:(?:và|and|rules?)[\s,/]*)*$", _FLAGS)


def _cite_groups(clause: str) -> list:
    """Nhóm rule id: (start, end, ids). Nhóm = mọi id trong cùng cặp ngoặc, hoặc dãy id liền nhau
    chỉ ngăn bởi dấu phẩy/khoảng trắng/'và'/'and'/'rule(s)'/'/'."""
    groups, in_paren = [], []
    for paren in _PAREN.finditer(clause):
        ids = [m.group(1) for m in _RULE_CITE.finditer(clause, paren.start(), paren.end())]
        if ids:
            groups.append([paren.start(), paren.end(), ids])
            in_paren.append((paren.start(), paren.end()))
    run = None
    for m in _RULE_CITE.finditer(clause):
        if any(a <= m.start() < b for a, b in in_paren):
            continue
        if run and _CITE_GAP.match(clause[run[1]:m.start()]):
            run[1] = m.end()
            run[2].append(m.group(1))
        else:
            run = [m.start(), m.end(), [m.group(1)]]
            groups.append(run)
    return groups


def _distance(match: re.Match, group) -> int:
    if group[1] <= match.start():
        return match.start() - group[1]
    if group[0] >= match.end():
        return group[0] - match.end()
    return 0


def _success_word_hits_failure(clause: str, matches: list) -> bool:
    """Từ thành công không bị phủ định gắn với nhóm rule gần nhất; cắm cờ nếu nhóm đó có rule thất bại."""
    groups = _cite_groups(clause)
    for m in matches:
        if _negated(clause, m):
            continue
        # Hòa khoảng cách: ưu tiên nhóm đứng sau từ (key phụ 0 cho nhóm sau).
        nearest = min(groups, key=lambda g: (_distance(m, g), 0 if g[0] >= m.end() else 1))
        if any(i in FAILURE_RULE_IDS for i in nearest[2]):
            return True
    return False


def find_contradictions(text: str) -> list:
    flagged = []
    if not isinstance(text, str):
        return flagged
    text = unicodedata.normalize("NFC", text)
    for clause in (c.strip() for c in _CONTRA_SPLIT.split(text) if c and c.strip()):
        if _FAILURE.search(clause):
            continue
        matches = list(_SUCCESS_WORD.finditer(clause))
        if not matches or all(_negated(clause, m) for m in matches):
            continue
        cited = _RULE_CITE.findall(clause)
        if not any(i in FAILURE_RULE_IDS for i in cited):
            continue
        # Không trích rule thành công nào: giữ hành vi cũ. Ngược lại xét nhóm rule gần từ "thành công" nhất.
        if (not any(i in SUCCESS_RULE_IDS for i in cited)
                or _success_word_hits_failure(clause, matches)):
            flagged.append(clause[:MAX_CLAUSE_CHARS])
    return flagged


def contradiction_check(result: dict, aggregate=None) -> dict:
    """Trả provenance["contradiction_check"]; status: clean | flagged."""
    clauses = []
    for text in analysis_texts(result):
        clauses.extend(find_contradictions(text))
    return {"status": "flagged" if clauses else "clean", "clauses": clauses}
