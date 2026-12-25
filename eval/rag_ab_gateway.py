"""A/B/C RAG trên 33 cảnh báo với một model gateway (OpenAI-compatible).

Ba nhánh dùng chung prompt, playbook, bộ phân tích và sàn severity của bản đóng băng `--frozen`; chỉ khối RAG khác nhau:
  none  : không RAG
  exact : RAG như bản đóng băng (ngưỡng 1,0 trên L2 chặn hết phần ngữ nghĩa, chỉ còn tra theo mã)
  cosine: `ai_module/rag.py` hiện tại (cosine, ngưỡng 0,28)
Prompt trùng hệt nhau giữa các nhánh chỉ gọi một lần. Mỗi prompt chạy một lần, không chọn kết quả.
Dữ liệu gửi ra ngoài: 33 case eval đã khử nhạy cảm, không gửi log lab.

  python eval/rag_ab_gateway.py --frozen ../siem-bcbv-asr --contexts-only
  python eval/rag_ab_gateway.py --frozen ../siem-bcbv-asr --model gwai/... --output eval/rag-ab-....json
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import math
import os
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
ARMS = ("none", "exact", "cosine")
METRICS = {
    "severity": "CHÍNH: severity cuối khớp expected / 33; so cặp bằng McNemar chính xác hai phía",
    "severity_model": "PHỤ: severity do model trả, trước nhánh playbook và sàn",
    "mitre": "PHỤ: tập mã MITRE của model khớp đúng expected / 33",
    "invalid": "lượt lỗi hoặc local_fallback tính là sai và đếm riêng",
    "label_limit": "nhãn do một người gán, bản nháp; không dùng để kết luận AI tốt hơn rule.level",
}
csv.field_size_limit(10 ** 9)

def wilson(k, n, z=1.959964):
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]

def mcnemar(a, b):
    x, y = sum(p and not q for p, q in zip(a, b)), sum(q and not p for p, q in zip(a, b))
    p = min(1.0, 2 * sum(math.comb(x + y, i) for i in range(min(x, y) + 1)) / 2 ** (x + y))
    return {"only_first": x, "only_second": y, "p": round(p, 4)}

def build_contexts(cases, extracted, normalize):
    """Hai khối RAG cho mỗi case. Dùng lại vector đã lưu trong index cũ nên chỉ nhúng 33 truy vấn."""
    import chromadb
    spec = importlib.util.spec_from_file_location("rag_current", ROOT / "ai_module" / "rag.py")
    rag = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rag)
    source = ROOT / "ai_module" / "rag_data" / "chroma"
    old = json.loads((source / "index_manifest.json").read_text(encoding="utf-8"))
    with TemporaryDirectory(prefix="rag-ab-", ignore_cleanup_errors=True) as tmp:
        shutil.copytree(source, Path(tmp) / "old")
        client = chromadb.PersistentClient(path=str(Path(tmp) / "old"))
        rows = client.get_collection(old["collection_name"]).get(include=["documents", "embeddings"])
        vectors = {d: [float(x) for x in e] for d, e in zip(rows["documents"], rows["embeddings"])}

        class Reuse(rag.RuleRAG):
            digest = None
            def _embed(self, text):
                return vectors.get(text) or super()._embed(text)
            def _require_embedding_identity(self, expected):
                if self.digest != expected:
                    type(self).digest = None
                    super()._require_embedding_identity(expected)
                    type(self).digest = expected
                return datetime.now(timezone.utc).isoformat()

        store = Reuse(data_dir=ROOT / "ai_module" / "rag_data", persist_dir=Path(tmp) / "new", in_memory=True)
        store.ensure_indexed()
        manifest = store.manifest_metadata()
        assert manifest["corpus_digest"] == old["corpus_digest"]
        assert manifest["embedding_model_digest"] == old["embedding_model_digest"]
        out = {}
        for cid in cases:
            ext = extracted[cid]
            query = lambda limit: store.query(str(ext.get("rule.id", "")), str(ext.get("rule.description", "")),
                                              mitre_ids=normalize(ext.get("rule.mitre.id"))[:rag.MAX_TOP_K],
                                              max_distance=limit, include_provenance=True)
            exact, exact_prov = query(0.0)
            new, new_prov = query(None)
            assert exact_prov["semantic_count"] == 0
            out[cid] = {"none": "", "exact": store.format_context(exact), "cosine": store.format_context(new),
                        "exact_count": new_prov["exact_count"], "semantic_count": new_prov["semantic_count"],
                        "filtered_count": new_prov["filtered_count"], "status": new_prov["status"],
                        "documents": [r["document_id"] for r in new]}
        store.close()
        client.close()
    return out, {"corpus_digest": old["corpus_digest"], "threshold": rag.DEFAULT_RELEVANCE_THRESHOLD,
                 "distance_space": rag.COLLECTION_DISTANCE_SPACE,
                 "rag_py_sha256": hashlib.sha256((ROOT / "ai_module" / "rag.py").read_bytes()).hexdigest()}

def gateway_client(url, key):
    class Client:
        """Thay ollama.Client: giữ nguyên messages/schema, chỉ đổi nơi gửi."""
        def __init__(self, **_):
            pass
        def chat(self, model, messages, format, options, think=False):
            response = requests.post(f"{url}/chat/completions", timeout=240, allow_redirects=False,
                headers={"Authorization": f"Bearer {key}"},
                json={"model": model, "messages": messages, "stream": False, "temperature": 0, "seed": options.get("seed"),
                      "response_format": {"type": "json_schema", "json_schema": {
                          "name": "alert_analysis", "strict": True, "schema": format}}})
            response.raise_for_status()
            body = response.json()
            return {"message": {"content": body["choices"][0]["message"].get("content")}, "model": body.get("model", ""),
                    "done_reason": body["choices"][0].get("finish_reason")}
        def list(self):
            return {"models": []}
    return Client

def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--frozen", required=True)
    ap.add_argument("--model")
    ap.add_argument("--output")
    ap.add_argument("--contexts-only", action="store_true")
    args = ap.parse_args()
    if not args.contexts_only and not (args.model and args.output):
        ap.error("cần --model và --output")
    if args.output and Path(args.output).exists():
        raise FileExistsError(args.output)
    frozen = Path(args.frozen).resolve()
    sys.path.insert(0, str(frozen / "ai_module"))
    import llm
    from extractor import extract_fields, format_for_llm, normalize_mitre_ids
    from playbooks import get_playbook
    assert Path(llm.__file__).resolve().is_relative_to(frozen)
    fields = yaml.safe_load((frozen / "ai_module" / "config.example.yaml").read_text(encoding="utf-8"))["extractor"]["fields"]
    items = json.loads((ROOT / "eval" / "manifest.json").read_text(encoding="utf-8"))
    ids = [i["case_id"] for i in items]
    load = lambda key: {i["case_id"]: json.loads((ROOT / i[key]).read_text(encoding="utf-8")) for i in items}
    expected = load("expected_file")
    extracted = {cid: extract_fields(alert, fields) for cid, alert in load("case_file").items()}
    contexts, rag_meta = build_contexts(ids, extracted, normalize_mitre_ids)

    # Khối dữ liệu của hai nhánh đầu phải trùng mã băm với lượt đã công bố 07/12.
    llm_hash = lambda cid, arm: hashlib.sha256("\n\n".join(filter(None, [
        llm._untrusted_message("ALERT", format_for_llm(extracted[cid])),
        llm._untrusted_message("RAG_CONTEXT", contexts[cid][arm]) if contexts[cid][arm] else ""])).encode()).hexdigest()
    same = {}
    for arm, name in (("none", "norag"), ("exact", "rag")):
        with (ROOT / "eval" / f"ab-{name}-20261207.csv").open(encoding="utf-8") as fh:
            past = {r["case_id"]: json.loads(r["provenance_json"])["request_data_sha256"] for r in csv.DictReader(fh)}
        same[arm] = sum(past[c] == llm_hash(c, arm) for c in ids)
    changed = [c for c in ids if contexts[c]["exact"] != contexts[c]["cosine"]]
    print("prompt trùng mã băm lượt 07/12:", same, "/ 33")
    print("case có ngữ cảnh đổi sau khi sửa ngưỡng:", len(changed), changed)
    print("số đoạn ngữ nghĩa lọt vào:", {c: contexts[c]["semantic_count"] for c in ids if contexts[c]["semantic_count"]})
    if args.contexts_only:
        return

    gateway = yaml.safe_load((ROOT / "ai_module" / "config.yaml").read_text(encoding="utf-8"))["gateway"]
    env_name = str(gateway.get("api_key_env") or "").strip()
    api_key = (os.environ.get(env_name) if env_name else None) or str(gateway.get("api_key") or "").strip()
    llm.ollama_sdk = type("Sdk", (), {"Client": gateway_client(gateway["base_url"].rstrip("/"), api_key)})
    report = {"metrics": METRICS, "meta": {
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "model": args.model, "temperature": 0,
        "prompt_version": llm.SOC_PROMPT_VERSION, "playbooks": True, "cases": len(ids), "rag": rag_meta,
        "same_request_as_20261207": same, "changed_context_cases": changed}, "summary": {}, "contexts": contexts, "runs": []}
    save = lambda: Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    save()

    def one(job):
        cid, context = job
        started, result, prov, error = time.perf_counter(), {}, {}, ""
        try:
            result, prov = llm.analyze_alert(format_for_llm(extracted[cid]), context, model=args.model, include_provenance=True,
                                             playbook=get_playbook(extracted[cid].get("rule.id", "")), extracted=extracted[cid])
        except Exception as exc:
            error = type(exc).__name__ + (f" {exc.response.status_code}" if getattr(exc, "response", None) is not None else "")
        pb = prov.get("playbook") or {}
        print(cid, result.get("severity"), f"{time.perf_counter() - started:.0f}s", error, flush=True)
        return {"severity": result.get("severity"),
                "severity_model": pb.get("model_severity") or prov.get("severity_floor_applied") or result.get("severity"),
                "severity_source": pb.get("severity_source", ""), "mitre": llm.extract_mitre_ids(result.get("mitre", "")),
                "summary": result.get("summary", ""), "root_cause": result.get("root_cause", ""),
                "output_origin": prov.get("output_origin", ""), "response_model": prov.get("response_model", ""),
                "latency_s": round(time.perf_counter() - started, 1), "error": error}

    jobs = list(dict.fromkeys((c, contexts[c][arm]) for c in ids for arm in ARMS))
    with ThreadPoolExecutor(4) as pool:
        done = dict(zip(jobs, pool.map(one, jobs)))
    ok = {}
    for arm in ARMS:
        rows = [{"case_id": c, "arm": arm, "expected": expected[c]["severity"], **done[c, contexts[c][arm]]} for c in ids]
        report["runs"] += rows
        good = [r["output_origin"] == "ollama_model" and not r["error"] for r in rows]
        ok[arm] = [g and r["severity"] == r["expected"] for g, r in zip(good, rows)]
        model_ok = sum(g and r["severity_model"] == r["expected"] for g, r in zip(good, rows))
        mitre_ok = sum(g and set(r["mitre"]) == set(expected[r["case_id"]]["mitre_ids"]) for g, r in zip(good, rows))
        report["summary"][arm] = {"invalid": good.count(False), **{
            name: {"k": k, "n": len(ids), "wilson95": wilson(k, len(ids))}
            for name, k in (("severity", sum(ok[arm])), ("severity_model", model_ok), ("mitre", mitre_ok))}}
    report["summary"]["mcnemar"] = {f"{a} vs {b}": mcnemar(ok[a], ok[b])
                                    for a, b in (("exact", "none"), ("cosine", "none"), ("cosine", "exact"))}
    report["meta"].update(calls=len(jobs), finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    save()
    print(json.dumps(report["summary"], ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
