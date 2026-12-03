"""So nhãn MITRE của mitre_mapper (code) với expected `mitre_ids` và nhãn tĩnh Wazuh trên 33 ca eval.

Deterministic, không gọi Ollama/Indexer. Không sửa eval/cases hay eval/expected.
Chạy: python eval/mitre_mapping_eval.py [--out-prefix eval/mitre-mapping-20261203]
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai_module"))
import mitre_mapper  # noqa: E402

CASES, EXPECTED = ROOT / "eval" / "cases", ROOT / "eval" / "expected"
DEFAULT_PREFIX = ROOT / "eval" / "mitre-mapping-20261203"

# Định nghĩa ATT&CK rút gọn để người phân xử đối chiếu bất đồng.
DEFINITIONS = {
    "T1021": "Remote Services: dùng tài khoản hợp lệ đăng nhập dịch vụ từ xa (SSH, RDP...).",
    "T1021.004": "SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa.",
    "T1059.007": "JavaScript: thực thi mã JavaScript (kể cả chèn qua web).",
    "T1070.004": "File Deletion: xóa file để che dấu vết/dọn công cụ sau xâm nhập.",
    "T1078": "Valid Accounts: dùng tài khoản hợp lệ (đã lấy được) để truy cập hoặc duy trì.",
    "T1110": "Brute Force: đoán/vét mật khẩu hoặc thông tin xác thực.",
    "T1110.001": "Password Guessing: thử nhiều mật khẩu cho tài khoản đích.",
    "T1485": "Data Destruction: phá hủy dữ liệu/file hàng loạt làm mất khả dụng.",
    "T1548.003": "Sudo and Sudo Caching: lạm dụng sudo để nâng quyền.",
    "T1562.001": "Disable or Modify Tools: vô hiệu/sửa công cụ bảo mật (vd. dừng agent).",
    "T1565.001": "Stored Data Manipulation: sửa dữ liệu lưu trữ để làm sai lệch kết quả.",
    "T1595.002": "Vulnerability Scanning: quét lỗ hổng chủ động vào mục tiêu.",
}


def _scores(predicted: set, expected: set) -> dict:
    hit = len(predicted & expected)
    return {
        "tp": hit, "predicted": len(predicted), "expected": len(expected),
        "precision": hit / len(predicted) if predicted else (1.0 if not expected else 0.0),
        "recall": hit / len(expected) if expected else 1.0,
        "exact": predicted == expected,
    }


def _micro(rows: list[dict], key: str) -> dict:
    tp = sum(r[key]["tp"] for r in rows)
    pred = sum(r[key]["predicted"] for r in rows)
    exp = sum(r[key]["expected"] for r in rows)
    return {
        "precision": round(tp / pred, 3) if pred else 1.0,
        "recall": round(tp / exp, 3) if exp else 1.0,
        "exact_match": f"{sum(r[key]['exact'] for r in rows)}/{len(rows)}",
        "exact_rate": round(sum(r[key]["exact"] for r in rows) / len(rows), 3) if rows else 0.0,
        "tp": tp, "predicted": pred, "expected": exp,
    }


def evaluate() -> dict:
    rows = []
    for case_path in sorted(CASES.glob("*.json")):
        alert = json.loads(case_path.read_text(encoding="utf-8"))
        expected_doc = json.loads((EXPECTED / case_path.name).read_text(encoding="utf-8"))
        expected = set(expected_doc.get("mitre_ids") or [])
        static = set(mitre_mapper.normalize_ids((alert.get("rule") or {}).get("mitre", {}).get("id")))
        mapping = mitre_mapper.map_alert_mitre(alert)
        mapped = {t["id"] for t in mapping["techniques"]}
        rows.append({
            "case_id": case_path.stem, "rule_id": str((alert.get("rule") or {}).get("id", "")),
            "expected": sorted(expected), "mapper": sorted(mapped), "static": sorted(static),
            "tiers": {t["id"]: t["tier"] for t in mapping["techniques"]},
            "basis": {t["id"]: t["basis"] for t in mapping["techniques"]},
            "suppressed": mapping["suppressed"], "static_unmapped": mapping["static_unmapped"],
            "mapper_scores": _scores(mapped, expected), "static_scores": _scores(static, expected),
        })
    disagreements = []
    for row in rows:
        expected, mapped = set(row["expected"]), set(row["mapper"])
        for technique in sorted(expected ^ mapped):
            kind = "mapper_thiếu" if technique in expected else "mapper_thêm"
            if kind == "mapper_thiếu":
                reasons = [s["reason"] for s in row["suppressed"] if s["id"] == technique]
                reason = reasons[0] if reasons else "no_rule_for_technique"
            else:
                reason = row["basis"].get(technique, "")
            disagreements.append({
                "case_id": row["case_id"], "rule_id": row["rule_id"], "technique": technique, "kind": kind,
                "tier": row["tiers"].get(technique, ""), "reason": reason,
                "in_static": technique in row["static"],
                "definition": DEFINITIONS.get(technique, mitre_mapper.TECHNIQUE_NAMES.get(technique, "")),
            })
    return {
        "mapper_version": mitre_mapper.MITRE_MAPPING_VERSION, "case_count": len(rows),
        "totals": {"mapper": _micro(rows, "mapper_scores"), "static_wazuh": _micro(rows, "static_scores")},
        "cases": rows, "disagreements": disagreements,
    }


def render_markdown(report: dict) -> str:
    totals = report["totals"]
    out = [
        "# So sánh gán nhãn MITRE: mapper (code) vs nhãn tĩnh Wazuh",
        "",
        "> Lưu ý: `mitre_ids` expected do tác giả gán trước đây và phần lớn chép lại nhãn tĩnh của Wazuh. "
        "Bất đồng giữa mapper và expected KHÔNG tự động là lỗi mapper; cần người phân xử "
        "(bảng bất đồng bên dưới kèm định nghĩa ATT&CK). Expected không bị sửa.",
        "> Mapper chạy trên đúng 1 alert/ca (không có ngữ cảnh chuỗi hành vi của cửa sổ), nên các luật "
        "cần nhiều alert (brute-force >=5, tạo rồi xóa, đăng nhập sau brute-force) chỉ phát huy ở đường cửa sổ.",
        "",
        f"Mapper `{report['mapper_version']}`, {report['case_count']} ca. Tier: E = evidence, H = hypothesis.",
        "",
        "## Tổng (micro)",
        "",
        "| Phương pháp | Precision | Recall | Exact-match | TP/pred/exp |",
        "|---|---|---|---|---|",
    ]
    for name, key in (("Mapper (code)", "mapper"), ("Nhãn tĩnh Wazuh", "static_wazuh")):
        t = totals[key]
        out.append(f"| {name} | {t['precision']} | {t['recall']} | {t['exact_match']} | "
                   f"{t['tp']}/{t['predicted']}/{t['expected']} |")
    out += ["", "## Theo ca", "",
            "| Ca | Rule | Expected | Mapper | Tĩnh Wazuh | Mapper đúng hoàn toàn |", "|---|---|---|---|---|---|"]
    for row in report["cases"]:
        mapper = ", ".join(f"{i}({'E' if row['tiers'][i] == 'evidence' else 'H'})" for i in row["mapper"]) or "-"
        out.append(f"| {row['case_id']} | {row['rule_id']} | {', '.join(row['expected']) or '-'} | {mapper} | "
                   f"{', '.join(row['static']) or '-'} | {'có' if row['mapper_scores']['exact'] else 'không'} |")
    out += ["", "## Bất đồng mapper vs expected (cần phân xử)", "",
            "| Ca | Rule | Kỹ thuật | Loại | Tier | Lý do | Có trong nhãn tĩnh | Định nghĩa ATT&CK |",
            "|---|---|---|---|---|---|---|---|"]
    for d in report["disagreements"]:
        out.append(f"| {d['case_id']} | {d['rule_id']} | {d['technique']} | {d['kind']} | {d['tier'] or '-'} | "
                   f"{d['reason']} | {'có' if d['in_static'] else 'không'} | {d['definition']} |")
    if not report["disagreements"]:
        out.append("| (không có) | | | | | | | |")
    return "\n".join(out) + "\n"


def main(argv=None) -> dict:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-prefix", default=str(DEFAULT_PREFIX))
    args = parser.parse_args(argv)
    report = evaluate()
    prefix = Path(args.out_prefix)
    prefix.with_suffix(".json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    prefix.with_suffix(".md").write_text(render_markdown(report), encoding="utf-8")
    return report


if __name__ == "__main__":
    result = main()
    print(json.dumps(result["totals"], ensure_ascii=False, indent=2))
