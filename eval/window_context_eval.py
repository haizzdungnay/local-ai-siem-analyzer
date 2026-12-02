"""Measure #34 on retained Indexer alerts and the locked development corpus."""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
import warnings
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import requests
from urllib3.exceptions import InsecureRequestWarning

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai_module"))
from analysis_service import ANALYSIS_VERSION, AnalysisService, aggregate_alerts, aggregate_rule_buckets
from cloud_context import analyze_cloud_window
from dashboard_store import DashboardStore
from dashboard_worker import DashboardRuntime
from context_budget import check_usage, plan_context
from extractor import normalize_mitre_ids
from llm import _clean_payload_text, _ollama_window_chat, detect_system_hardware
from rag import RuleRAG
from reader import fetch_alerts_window, load_config, validate_ollama_base_url

BASELINE = "qwen2.5:7b"
CANDIDATE = "hf.co/HRB25/qwen35-9b-pentest-v5:Q4_K_M"
WINDOWS = {
    "small": ("2026-08-10T00:00:00Z", "2026-08-11T00:00:00Z"),
    "medium": ("2026-08-11T00:00:00Z", "2026-08-12T00:00:00Z"),
    "large": ("2026-10-13T00:00:00Z", "2026-10-14T00:00:00Z"),
}
# Frozen before inference. Covers all reference severities and SSH, FIM and routine activity.
CASE_IDS = ("ssh-5503-01", "ssh-5712-01", "fim-554-01", "fim-553-01", "benign-5715-01", "benign-503-01")
PARAMETERS = {"num_ctx": 4096, "max_tokens": 768, "temperature": 0, "top_p": 1}
MARKERS = ("AURORA-417", "CEDAR-683", "ORBIT-259", "RAG-EMBER-531")
CANARY_FIELDS = ("first", "middle", "last", "reference")
CANARY_SCHEMA = {"type": "object", "properties": {key: {"type": "string"} for key in CANARY_FIELDS},
                 "required": list(CANARY_FIELDS), "additionalProperties": False}


def canary_messages():
    # ponytail: synthetic identifiers exercise recall without capturing model prose or live alert text.
    filler = "Routine observations are irrelevant to this test. " * 22
    system = ("Copy the exact value after each label into its matching JSON field. "
              "Labels are first, middle, last and reference. All four values are supplied below.")
    text = (f"first: {MARKERS[0]}\n{filler}\nmiddle: {MARKERS[1]}\n{filler}\n"
            f"Retrieved reference context\nreference: {MARKERS[3]}\n\nlast: {MARKERS[2]}")
    return [{"role": "system", "content": system}, {"role": "user", "content": text}]


def parse_canary(text):
    output = json.loads(_clean_payload_text(text))
    if not isinstance(output, dict) or set(output) != set(CANARY_FIELDS) or not all(
        isinstance(output[key], str) for key in CANARY_FIELDS
    ):
        raise ValueError("invalid canary response")
    return output


def run_canary(base_url, model):
    messages = canary_messages()
    budget = plan_context(messages, CANARY_SCHEMA, PARAMETERS["num_ctx"], PARAMETERS["max_tokens"])
    started = time.perf_counter()
    reply = _ollama_window_chat(
        base_url, 240, model=model, messages=messages, format=CANARY_SCHEMA, keep_alive="15m",
        options={"num_ctx": budget["context_limit"], "num_predict": budget["output_limit"],
                 "temperature": PARAMETERS["temperature"], "seed": 42},
    )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    budget["status"] = check_usage(budget, reply.get("done_reason"), reply.get("prompt_eval_count"), reply.get("eval_count"))
    try:
        output = parse_canary(reply.get("message", {}).get("content", ""))
    except ValueError:
        output = {}
    fields = [output.get(key) == marker for key, marker in zip(CANARY_FIELDS, MARKERS)]
    return {"protocol": "structured-canary-v2", "model": model, "positions": dict(zip(CANARY_FIELDS, fields)),
            "pass": all(fields) and budget["status"] == "within_estimate", "budget": budget,
            "prompt_eval_count": reply.get("prompt_eval_count"), "eval_count": reply.get("eval_count"),
            "elapsed_ms": elapsed_ms}


def run_cloud_canary(base_url, model):
    validate_ollama_base_url(base_url, allow_remote=True)
    key = os.environ.get("SIEM_CONTEXT_CLOUD_API_KEY")
    headers = {"Authorization": f"Bearer {key}"} if key else {}

    def stream(payload):
        with requests.post(f"{base_url.rstrip('/')}/chat/completions", headers=headers, json=payload,
                           timeout=(15, 120), stream=True, allow_redirects=False) as response:
            if response.status_code != 200:
                raise RuntimeError(f"Cloud canary HTTP {response.status_code}")
            for line in response.iter_lines():
                if line.startswith(b"data: ") and line != b"data: [DONE]":
                    yield json.loads(line[6:])

    messages = canary_messages()
    output, audit = analyze_cloud_window(
        messages[0]["content"], messages[1]["content"], model=model, max_context_tokens=8192,
        max_output_tokens=1024, transport=stream, enabled=True, schema=CANARY_SCHEMA, parse_output=parse_canary,
    )
    fields = {key: (output or {}).get(key) == marker for key, marker in zip(CANARY_FIELDS, MARKERS)}
    return {"protocol": "structured-canary-v2", "synthetic_only": True, "model": model,
            "positions": fields, "pass": not audit["partial"] and all(fields.values()), **audit}


def parse_window_args(values):
    """Parse repeatable NAME=START/END (ISO-8601 UTC) into a windows dict; raise ValueError if invalid."""
    windows = {}
    for value in values:
        name, separator, span = value.partition("=")
        start, slash, end = span.partition("/")
        if not (separator and slash and name.strip() and start and end):
            raise ValueError(f"invalid --window {value!r}: expected NAME=START/END")
        name = name.strip()
        if name in windows:
            raise ValueError(f"duplicate --window name {name!r}")
        parsed = []
        for part in (start, end):
            try:
                moment = datetime.fromisoformat(part.replace("Z", "+00:00"))
            except ValueError:
                raise ValueError(f"invalid --window {value!r}: unparseable timestamp {part!r}") from None
            if moment.tzinfo is None:
                raise ValueError(f"invalid --window {value!r}: timestamp {part!r} needs a UTC offset or Z")
            parsed.append(moment)
        if parsed[0] >= parsed[1]:
            raise ValueError(f"invalid --window {value!r}: START must be before END")
        windows[name] = (start, end)
    return windows


def resolve_windows(values):
    """Return (windows, source): CLI windows replace the defaults for the whole run."""
    if values:
        return parse_window_args(values), "cli"
    return dict(WINDOWS), "default"


def windows_evidence(windows, source):
    return {"windows": {name: list(span) for name, span in windows.items()}, "windows_source": source}


def read_json(path):
    return path.read_bytes(), json.loads(path.read_text(encoding="utf-8"))


def load_cases():
    _, manifest = read_json(ROOT / "eval/manifest.json")
    indexed = {case["case_id"]: case for case in manifest}
    cases, digests = {}, {}
    for case_id in CASE_IDS:
        meta = indexed[case_id]
        hit_bytes, hit = read_json(ROOT / meta["case_file"])
        label_bytes, label = read_json(ROOT / meta["expected_file"])
        cases[case_id] = (hit if "_source" in hit else {"_source": hit}, label["severity"])
        digests[case_id] = {"case_sha256": hashlib.sha256(hit_bytes).hexdigest(),
                           "reference_sha256": hashlib.sha256(label_bytes).hexdigest()}
    return cases, digests


def corpus_slice(destination, groups):
    source = ROOT / "ai_module/rag_data"
    rule_ids = {group["rule_id"] for group in groups}
    techniques = {technique for group in groups for technique in group["mitre"]}
    _, all_rules = read_json(source / "wazuh_rules.json")
    rules = [row for row in all_rules if str(row["id"]) in rule_ids]
    for row in rules:
        techniques.update(normalize_mitre_ids(row.get("mitre")))
    _, all_techniques = read_json(source / "mitre_techniques.json")
    mitre = [row for row in all_techniques if row["id"] in techniques]
    for filename, rows in (("wazuh_rules.json", rules), ("mitre_techniques.json", mitre)):
        (destination / filename).write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    return {"scope": "window-and-case-rule-slice", "rules": len(rules), "techniques": len(mitre)}


def export_row(audit, result, status):
    budget = audit.get("context_budget", {})
    rag = audit.get("rag", {})
    return {
        "job_status": status,
        "severity": result["severity"],
        "schema_valid": audit.get("output_origin") == "ollama_model",
        "fallback": audit.get("output_origin") == "local_fallback",
        "done_reason": audit.get("done_reason"),
        "model_digest": audit.get("model_digest"),
        "request_data_sha256": audit.get("request_data_sha256"),
        "budget": budget,
        "timings_ms": audit.get("timings_ms", {}),
        "rag": {key: rag.get(key) for key in ("status", "query_count", "submitted_chunks", "context_chars")},
    }


def summarize(rows):
    scores, keys = {}, {(row["model"], row["rag_enabled"]) for row in rows if "expected" in row}
    for model, rag_enabled in sorted(keys):
        selected = [row for row in rows if row.get("model") == model and row.get("rag_enabled") == rag_enabled
                    and "expected" in row]
        matrix = Counter((row["expected"], row["severity"]) for row in selected)
        scores[f"{model} / RAG={rag_enabled}"] = {
            "cases": len(selected), "correct": sum(row["expected"] == row["severity"] for row in selected),
            "schema_valid": sum(row["schema_valid"] for row in selected),
            "fallbacks": sum(row["fallback"] for row in selected),
            "median_ms": round(statistics.median(row["wall_ms"] for row in selected), 3),
            "confusion_matrix": [{"expected": k[0], "observed": k[1], "count": v} for k, v in sorted(matrix.items())],
        }
    return scores


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--ollama", help="Dedicated local Ollama instance")
    parser.add_argument("--cloud-base-url", help="Explicit OpenAI-compatible /v1 endpoint for synthetic canary only")
    parser.add_argument("--cloud-model")
    parser.add_argument("--window", action="append", default=[], metavar="NAME=START/END",
                        help="Repeatable; replaces the built-in windows, e.g. small=2026-12-01T06:30:00Z/2026-12-01T06:52:00Z")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        windows, windows_source = resolve_windows(args.window)
    except ValueError as error:
        parser.error(str(error))
    if args.cloud_base_url or args.cloud_model:
        if not args.cloud_base_url or not args.cloud_model or args.config or args.ollama:
            parser.error("cloud canary needs --cloud-base-url and --cloud-model only")
        if args.window:
            parser.error("--window cannot be combined with cloud canary")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        if args.output.exists():
            raise FileExistsError("choose a new evidence file")
        result = run_cloud_canary(args.cloud_base_url, args.cloud_model)
        with args.output.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        raise SystemExit(0 if result["pass"] else 1)
    if not args.config or not args.ollama:
        parser.error("lab benchmark needs --config and --ollama")
    validate_ollama_base_url(args.ollama)
    cases, digests = load_cases()
    cfg = load_config(args.config)
    if cfg["wazuh_indexer"].get("verify_ssl", True) is False:
        warnings.filterwarnings("ignore", category=InsecureRequestWarning)
    cfg["ollama"] = {**cfg["ollama"], "base_url": args.ollama, "allow_remote": False, "timeout": 240}
    cfg["dashboard"] = {**cfg.get("dashboard", {}), "max_alerts_per_job": 2000}
    cfg["playbooks"] = {**cfg.get("playbooks", {}), "enabled": False}

    def ask(method, path, **kwargs):
        response = requests.request(method, args.ollama.rstrip("/") + path, timeout=45,
                                    allow_redirects=False, **kwargs)
        response.raise_for_status()
        return response.json()

    def resident(model):
        item = next((item for item in ask("GET", "/api/ps")["models"] if item["model"] == model), None)
        if item is None:
            return None
        return {key: item.get(key) for key in ("size", "size_vram", "context_length")}

    def unload(model):
        if resident(model) is not None:
            ask("POST", "/api/generate", json={"model": model, "keep_alive": 0})
            for _ in range(40):
                if resident(model) is None:
                    return
                time.sleep(0.25)
            raise RuntimeError("model did not unload")

    hardware = detect_system_hardware()
    models = (BASELINE, CANDIDATE)
    evidence = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "base_git_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "implementation_sha256": hashlib.sha256(b"".join(
            (ROOT / file).read_bytes() for file in ("ai_module/analysis_service.py", "ai_module/context_budget.py",
                                                  "ai_module/llm.py", "ai_module/dashboard_worker.py")
        )).hexdigest(),
        "ollama": ask("GET", "/api/version")["version"], "os": platform.system(), "python": platform.python_version(),
        "gpu": hardware["gpu_name"], "vram_mb": hardware["vram_total_mb"], "ram_mb": hardware["ram_total_mb"],
        "parameters": PARAMETERS, "language": "en", "seed": 42, "think": False,
        "indexer": "retained-read-only-lab-alerts", **windows_evidence(windows, windows_source),
        "models": {name: ask("POST", "/api/show", json={"model": name})["details"]["quantization_level"]
                   for name in models},
        "case_digests": digests, "label_status": "draft-single-reviewer", "lab": [], "comparison": [], "canary": [],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        raise FileExistsError("choose a new evidence file")

    def record(section, row):
        evidence[section].append(row)
        evidence["summary"] = summarize(evidence["comparison"])
        temporary = args.output.with_suffix(".tmp")
        temporary.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n")
        temporary.replace(args.output)
        print(section, row.get("case_id") or row.get("size") or row.get("model"),
              row.get("model"), row.get("job_status") or row.get("pass"), flush=True)

    with TemporaryDirectory(prefix="sie34-benchmark-") as scratch:
        scratch = Path(scratch)
        lab_groups = []
        for start, end in windows.values():
            fetched = fetch_alerts_window(cfg, start, end, max_alerts=2000)
            aggregate = (aggregate_rule_buckets(fetched) if fetched.get("analysis_mode") == "aggregate"
                         else aggregate_alerts(fetched["alerts"]))
            if not aggregate["total_alerts"]:
                raise RuntimeError("configured Indexer window has no retained alerts")
            lab_groups.extend(aggregate["groups"])
        for hit, _ in cases.values():
            lab_groups.extend(aggregate_alerts([hit])["groups"])
        evidence["corpus"] = corpus_slice(scratch, lab_groups)
        kb = RuleRAG(data_dir=scratch, embedding_model=cfg["rag"]["embedding_model"],
                     base_url=args.ollama, timeout=240, persist_dir=scratch / "chroma", in_memory=True)
        try:
            kb.ensure_indexed()
            evidence["corpus"]["manifest"] = kb.manifest_metadata()
            print("RAG index ready", evidence["corpus"]["manifest"]["document_count"], flush=True)
            store = DashboardStore(scratch / "dashboard.db")
            for model in models:
                for rag_enabled in (False, True):
                    cfg["rag"] = {**cfg["rag"], "enabled": rag_enabled}
                    service = AnalysisService(cfg)
                    service.rag = kb if rag_enabled else None
                    runtime = DashboardRuntime(store, cfg, service)
                    if model == BASELINE:
                        for size, (start, end) in windows.items():
                            unload(model)
                            for load in ("cold", "warm"):
                                before = resident(model)
                                job_id = store.create_job("manual_window", start, end, model, ANALYSIS_VERSION,
                                                          language="en", llm_parameters=PARAMETERS)
                                runtime._run_job(store.claim_next_job())
                                job = store.get_job_detail(job_id)
                                if not job["results"]:
                                    raise RuntimeError(f"lab job had no result ({job['status']})")
                                row = job["results"][0]
                                measured = export_row(row["provenance"], row["result"], job["status"])
                                measured.pop("request_data_sha256", None)
                                measured.update(size=size, model=model, rag_enabled=rag_enabled, load=load,
                                                resident_before=before, resident_after=resident(model),
                                                coverage=row["coverage"], window=[start, end])
                                record("lab", measured)
                    for case_id, (hit, expected) in cases.items():
                        started = time.perf_counter()
                        answer = service.analyze_aggregate(aggregate_alerts([hit]), model, "en", PARAMETERS)
                        measured = export_row(answer["provenance"], answer["analysis"],
                                              "partial" if answer["partial"] else "succeeded")
                        measured.update(case_id=case_id, model=model, rag_enabled=rag_enabled, expected=expected,
                                        wall_ms=round((time.perf_counter() - started) * 1000, 3))
                        record("comparison", measured)
                record("canary", run_canary(args.ollama, model))
                unload(model)
        finally:
            kb.close()


if __name__ == "__main__":
    main()
