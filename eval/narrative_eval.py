"""Đo chất lượng lời kể cửa sổ: trích dẫn dữ kiện (window-facts-v1) qua N lần chạy mỗi cửa sổ.

Mỗi lần chạy ghi: citation_check status/counts, term_errors, số mục key_findings có trích dẫn, có nhắc
ID SEQ hay không, severity do model vs severity cuối (sau sàn playbook). Phần code (facts, chuỗi, kiểm
trích dẫn) deterministic; phần LLM chỉ đo khi chạy live.

Chạy thử không cần Ollama (LLM giả, fixture replay #292 đã sanitize):
    python eval/narrative_eval.py --stub --repeat 3 --output eval/narrative-stub.json

Chạy live trên máy bàn (Ollama + Indexer; cửa sổ cron 11:58-12:02 giờ +07 = 04:58-05:02Z):
    python eval/narrative_eval.py --config ai_module/config.yaml --ollama http://localhost:11434 \
        --model qwen2.5:7b --repeat 3 --language vi \
        --window cron=2026-12-03T04:58:00Z/2026-12-03T05:02:00Z --output eval/narrative-20261203.json

KHÔNG commit file output chứa hostname/IP live chưa sanitize.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai_module"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util  # noqa: E402
import types  # noqa: E402
for _name in ("ollama", "chromadb"):       # --stub không cần SDK; live thì phải cài
    if _name not in sys.modules and importlib.util.find_spec(_name) is None:
        sys.modules[_name] = types.SimpleNamespace(Client=None, PersistentClient=None)
import analysis_service  # noqa: E402
from window_context_eval import parse_window_args  # noqa: E402

AGENT = {"id": "001", "name": "victim-ubuntu"}
CRON = "/etc/cron.d/labtest-mitre"


def _hit(rule, level, desc, ts, log, *, decoder="", program="", data=None, syscheck=None):
    source = {"timestamp": f"2026-12-02T{ts}.000+0700", "rule": {"id": rule, "level": level, "description": desc},
              "agent": AGENT, "full_log": log, "data": data or {},
              "predecoder": {"program_name": program}, "decoder": {"name": decoder}}
    if syscheck:
        source["syscheck"] = syscheck
    return {"_index": "wazuh-alerts", "_id": f"{rule}-{ts}", "_source": source}


def replay_292_hits():
    """Cửa sổ cron tạo→sửa→xóa + sudo (synthetic, dựng theo job #292; user labuser, host victim-ubuntu)."""
    sudo = lambda ts, cmd: _hit("5402", 3, "Successful sudo to ROOT executed.", ts,  # noqa: E731
                                f"sudo: labuser : TTY=pts/0 ; PWD=/home/labuser ; USER=root ; COMMAND={cmd}",
                                program="sudo", data={"srcuser": "labuser", "dstuser": "root", "command": cmd})
    pam = lambda rule, desc, ts, word: _hit(rule, 3, desc, ts,  # noqa: E731
                                            f"sudo: pam_unix(sudo:session): session {word} for user root",
                                            program="sudo", data={"dstuser": "root"})
    fim = lambda rule, desc, ts, event, **extra: _hit(  # noqa: E731
        rule, 5 if rule != "550" else 7, desc, ts, f"File '{CRON}' {event}", decoder="syscheck_new_entry",
        syscheck={"path": CRON, "event": event, **extra})
    hits = [
        sudo("11:58:00", "/usr/bin/tee /etc/cron.d/labtest-mitre"),
        fim("554", "File added to the system.", "11:58:00", "added"),
        sudo("11:58:20", "/usr/bin/tee -a /etc/cron.d/labtest-mitre"),
        fim("550", "Integrity checksum changed.", "11:58:20", "modified",
            changed_attributes=["size", "md5", "sha1", "sha256"]),
        sudo("11:59:00", "/bin/bash -c id"),
        sudo("11:59:34", "/usr/bin/rm /etc/cron.d/labtest-mitre"),
        fim("553", "File deleted.", "11:59:34", "deleted"),
    ]
    for ts in ("11:58:00", "11:58:20", "11:59:00", "11:59:34"):
        hits.append(pam("5501", "PAM: Login session opened.", ts, "opened"))
        hits.append(pam("5502", "PAM: Login session closed.", ts, "closed"))
    return hits


STUB_RESULT = {
    "summary": "Cửa sổ có file cron.d được tạo, sửa rồi xóa cùng lệnh sudo [SEQ1].",
    "severity": "medium", "mitre": [], "response_language": "vi", "confidence": 70,
    "key_findings": ["File /etc/cron.d/labtest-mitre được tạo, sửa nội dung rồi xóa [SEQ1].",
                     "Đăng nhập sudo thành công [F2]."],
    "next_steps": ["Xác minh người chạy sudo."],
    "assessment_basis": {"observed_facts": ["Có lệnh sudo ghi file [F2]."],
                         "inferences": ["Có thể là admin kiểm thử [SEQ1]."], "uncertainties": ["Chưa rõ ý đồ."],
                         "limitations": []},
}


def make_service(cfg):
    return analysis_service.AnalysisService(cfg)


def measure(output):
    """Một lần chạy → hàng số liệu."""
    analysis, prov = output["analysis"], output["provenance"]
    check = prov.get("citation_check") or {}
    findings = analysis.get("key_findings") or []
    cited = sum(bool(re.search(r"[\[(](?:F|SEQ)\d+[^\])]*[\])]", item)) for item in findings)
    text = json.dumps(analysis, ensure_ascii=False)
    return {
        "citation_status": check.get("status"), "citation_counts": check.get("counts"),
        "term_errors": check.get("term_errors", []),
        "findings": len(findings), "findings_cited": cited,
        "mentions_seq": bool(re.search(r"SEQ\d+", text)),
        "model_severity": (prov.get("window_severity") or {}).get("model_severity"),
        "final_severity": analysis.get("severity"),
        "fact_count": (prov.get("window_facts") or {}).get("fact_count"),
        "output_origin": prov.get("output_origin"),
    }


def run(args):
    rows = []
    original_analyze_window = analysis_service.analyze_window
    if args.stub:
        cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
               "extractor": {"fields": []}, "rag": {"enabled": False, "data_dir": "/nonexistent"},
               "dashboard": {}, "playbooks": {"enabled": True}}
        analysis_service.analyze_window = lambda prompt, **kw: (dict(STUB_RESULT), {"output_origin": "stub"})
        windows = {"replay292": analysis_service.aggregate_alerts(replay_292_hits())}
    else:
        from reader import fetch_alerts_window, load_config
        cfg = load_config(args.config)
        cfg["ollama"] = {**cfg["ollama"], "base_url": args.ollama, "allow_remote": False}
        windows = {}
        for name, (start, end) in parse_window_args(args.window).items():
            fetched = fetch_alerts_window(cfg, start, end, max_alerts=2000)
            windows[name] = (analysis_service.aggregate_rule_buckets(fetched)
                             if fetched.get("analysis_mode") == "aggregate"
                             else analysis_service.aggregate_alerts(fetched["alerts"]))
    try:
        service = make_service(cfg)
        for name, aggregate in windows.items():
            for attempt in range(1, args.repeat + 1):
                output = service.analyze_aggregate(aggregate, args.model, args.language, {"temperature": 0})
                rows.append({"window": name, "run": attempt, **measure(output)})
                print(name, attempt, rows[-1]["citation_status"], rows[-1]["findings_cited"], "/", rows[-1]["findings"])
    finally:
        analysis_service.analyze_window = original_analyze_window
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stub", action="store_true", help="LLM giả + fixture replay #292, không cần Ollama")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--ollama")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--language", default="vi", choices=["vi", "en"])
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--window", action="append", default=[], metavar="NAME=START/END")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.stub and not (args.config and args.ollama and args.window):
        parser.error("live needs --config, --ollama and at least one --window (or use --stub)")
    rows = run(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"rows": rows}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
