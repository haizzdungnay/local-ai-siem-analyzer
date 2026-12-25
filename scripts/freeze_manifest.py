"""scripts/freeze_manifest.py

Ghi manifest tái lập (reproducibility manifest) trước khi chạy đánh giá held-out (#27/#40, #32):
Git SHA, OS/Python, phiên bản package, hash file (playbook, rule Wazuh, prompt/schema, KB, config đã sanitize),
Ollama (phiên bản, digest model) và Wazuh Indexer (phiên bản, mapping timestamp).

- Dịch vụ không truy cập được (Ollama/Indexer, chưa cấu hình credential, thiếu package) thì ghi
  {"status": "unavailable", "reason": ...}; script không bao giờ dừng vì lý do đó.
- Đầu ra qua bước scrub cuối: không có IPv4, hostname/user/password/token từ config.
  Host Ollama non-loopback -> "<OLLAMA_HOST>", Indexer -> "<INDEXER_HOST>".
- Hash file text chuẩn hóa CRLF -> LF để checkout Windows/Linux cho cùng giá trị.
- `--verify PATH` tính lại Git SHA và hash file, báo drift (exit 1). Đây là phần "freeze".

Chạy từ thư mục gốc repo:
    python scripts/freeze_manifest.py --purpose freeze-before-heldout [--operator NAME] [--model qwen2.5:7b]
    python scripts/freeze_manifest.py --verify eval/manifests/manifest-<UTC>.json
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
AI_MODULE = ROOT / "ai_module"

MANIFEST_VERSION = "freeze-manifest-v1"
HTTP_TIMEOUT = 5
DEFAULT_MODELS = ("qwen2.5:7b",)
DEFAULT_EMBEDDING_MODEL = "nomic-embed-text"
DEFAULT_OLLAMA_URL = "http://localhost:11434"
OLLAMA_HOST_PLACEHOLDER = "<OLLAMA_HOST>"
INDEXER_HOST_PLACEHOLDER = "<INDEXER_HOST>"
ALERT_INDEX_PATTERN = "wazuh-alerts-*"
PACKAGES = ("requests", "PyYAML", "chromadb", "ollama", "Flask", "waitress", "pytest")
TEXT_SUFFIXES = {".py", ".yaml", ".yml", ".json", ".xml", ".md", ".txt", ".csv", ".html", ".js", ".css"}
MANIFEST_PUBLICATION_FILES = {"CHANGELOG.md", "HANDOFF.md", "docs/bcbv-fact-sheet.md"}

# Nguồn prompt/schema/chính sách; hash từng file (đổi dòng nào cũng thành drift).
SOURCE_FILES = (
    "ai_module/llm.py", "ai_module/playbooks.py", "ai_module/rag.py", "ai_module/extractor.py",
    "ai_module/overclaim.py", "ai_module/context_budget.py", "ai_module/analysis_service.py",
    "ai_module/reader.py", "ai_module/mitre_mapper.py", "ai_module/config.example.yaml",
)
# File quyết định kết quả phân tích cửa sổ, kết quả lưu/xuất hoặc cách hiển thị (#62).
# - window_facts.py: CODE_FACTS, chuỗi SEQ, citation_check.
# - auth_attempts.py: đếm lần thử xác thực, đưa vào dữ kiện.
# - window_investigation.py, investigation_service.py: điều tra cửa sổ, bằng chứng vào prompt.
# - dashboard_time.py: biên cửa sổ thời gian (cùng mốc nhưng khác alert nếu đổi).
# - dashboard_worker.py: trạng thái job, quality gate, timings_ms lưu vào kết quả.
# - dashboard_reports.py: nội dung export v1/v2 dùng làm bằng chứng số liệu.
# - main.py: đường phân tích một cảnh báo qua CLI.
# - web/app.js: hiển thị kết quả, provenance, cờ kiểm tra.
# Không theo dõi (không đổi nội dung phân tích): dashboard.py (route HTTP), dashboard_store.py
# (lưu trữ), notifier Telegram/Gmail và telegram_pdf.py (kênh gửi), approval/remediation/
# operator_auth (agent vận hành, tách khỏi phân tích), siem_mcp.py, security_test_runner.py,
# cloud_context.py (chỉ eval/window_context_eval.py dùng), build_*_kb.py (đầu ra KB đã được hash).
RESULT_FILES = (
    "ai_module/window_facts.py", "ai_module/auth_attempts.py", "ai_module/window_investigation.py",
    "ai_module/investigation_service.py", "ai_module/dashboard_time.py", "ai_module/dashboard_worker.py",
    "ai_module/dashboard_reports.py", "ai_module/main.py", "ai_module/web/app.js",
)
KB_GLOBS = ("ai_module/rag_data/*.json", "ai_module/rag_data_full/*.json")
PLAYBOOK_FILE = "ai_module/rag_data/playbooks.yaml"
GENERATED_IGNORED_FILES = {"ai_module/rag_data/elastic_playbooks.json"}
RULE_GLOB = "infra/wazuh/rules/*.xml"
EVAL_FILES = ("eval/test_set_lock.json", "eval/manifest.json", "eval/blind_cases.json")
EVAL_TREES = ("eval/cases", "eval/expected", "eval/stratified_370")

# Khóa config bị loại hoàn toàn khỏi hash/tóm tắt (secret, host, danh tính).
SECRET_KEY_RE = re.compile(
    r"(?i)pass(?:word|wd)?|secret|token|api[_-]?key|authorization|cookie|credential|identity|"
    r"^user(?:name)?$|_user$|email|chat_id|^host$|_host$|ca_bundle"
)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
PLACEHOLDER_PASSWORDS = {"", "CHANGE_ME", "changeme", "change_me"}


# --------------------------------------------------------------------------- hashing

def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    """SHA-256 nội dung file; file text chuẩn hóa CRLF -> LF."""
    data = Path(path).read_bytes()
    if Path(path).suffix.lower() in TEXT_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def manifest_digest(manifest: dict) -> str:
    """SHA-256 của JSON chuẩn hóa không gồm trường manifest_sha256."""
    body = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    return sha256_text(canonical_json(body))


def unavailable(reason: str) -> dict:
    return {"status": "unavailable", "reason": reason}


# --------------------------------------------------------------------------- sanitization

def _collect_sensitive_values(cfg: Any, found: set | None = None) -> set:
    """Giá trị của khóa secret/host trong config; dùng để scrub khỏi mọi chuỗi đầu ra."""
    found = set() if found is None else found
    if isinstance(cfg, dict):
        for key, value in cfg.items():
            if isinstance(value, (dict, list)):
                _collect_sensitive_values(value, found)
            elif SECRET_KEY_RE.search(str(key)) and isinstance(value, (str, int)) and not isinstance(value, bool):
                text = str(value)
                if len(text) >= 4 and text not in PLACEHOLDER_PASSWORDS:
                    found.add(text)
    elif isinstance(cfg, list):
        for item in cfg:
            _collect_sensitive_values(item, found)
    return found


def _scrub_string(text: str, sensitive: list[str]) -> str:
    for secret in sensitive:
        text = text.replace(secret, "<REDACTED>")

    def replace_ip(match: re.Match) -> str:
        try:
            ipaddress.IPv4Address(match.group(0))
        except ValueError:
            return match.group(0)
        return "<IP>"

    return IPV4_RE.sub(replace_ip, text)


def scrub(value: Any, extra_secrets=()) -> Any:
    """Bước cuối: bỏ giá trị của khóa secret, thay IPv4 và giá trị secret đã biết trong mọi chuỗi."""
    sensitive = sorted({s for s in extra_secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True)

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out = {}
            for key, item in node.items():
                if SECRET_KEY_RE.search(str(key)) and not isinstance(item, (dict, list)):
                    out[key] = "<REDACTED>"
                else:
                    out[key] = walk(item)
            return out
        if isinstance(node, list):
            return [walk(item) for item in node]
        if isinstance(node, str):
            return _scrub_string(node, sensitive)
        return node

    return walk(value)


def sanitize_config(cfg: Any) -> Any:
    """Cây config đã bỏ khóa secret/host (dùng để hash và tóm tắt)."""
    if isinstance(cfg, dict):
        return {k: sanitize_config(v) for k, v in cfg.items() if not SECRET_KEY_RE.search(str(k))}
    if isinstance(cfg, list):
        return [sanitize_config(v) for v in cfg]
    return cfg


# --------------------------------------------------------------------------- git

def _git(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.decode("utf-8", "replace").rstrip()


def _git_is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    try:
        done = subprocess.run(
            ["git", "-C", str(root), "merge-base", "--is-ancestor", ancestor, descendant],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def collect_git(root: Path) -> dict:
    head = _git(root, "rev-parse", "HEAD")
    if head is None:
        return unavailable("git không chạy được hoặc không phải repo")
    status = _git(root, "status", "--porcelain", "-uno") or ""
    modified = sorted({line[2:].strip().split(" -> ")[-1] for line in status.splitlines() if len(line) > 2})
    return {
        "head": head,
        "branch": _git(root, "rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(modified),
        "modified_tracked_files": modified,
        "origin_main": _git(root, "rev-parse", "origin/main"),
    }


# --------------------------------------------------------------------------- runtime

def collect_runtime(browser: str | None = None) -> dict:
    packages = {}
    for name in PACKAGES:
        try:
            packages[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
    return {
        "os": {"system": platform.system(), "release": platform.release(),
               "version": platform.version(), "machine": platform.machine()},
        "python": {"version": platform.python_version(), "implementation": platform.python_implementation()},
        "packages": dict(sorted(packages.items())),
        "browser": browser or "not_recorded",
        "local_clock": {"tzname": list(time.tzname),
                        "utc_offset_seconds": -(time.altzone if time.daylight and time.localtime().tm_isdst > 0
                                               else time.timezone)},
    }


# --------------------------------------------------------------------------- files

def _hash_entry(root: Path, rel: str) -> dict:
    path = root / rel
    try:
        return {"sha256": sha256_file(path)}
    except OSError as exc:
        return unavailable(f"không đọc được file: {type(exc).__name__}")


def collect_files(root: Path, config_path: Path | None = None) -> dict:
    """Hash từng file theo đường dẫn tương đối (key sắp xếp)."""
    rels: set[str] = {PLAYBOOK_FILE, *SOURCE_FILES, *RESULT_FILES, *EVAL_FILES}
    for pattern in (RULE_GLOB, *KB_GLOBS):
        rels.update(
            rel
            for p in root.glob(pattern)
            if (rel := p.relative_to(root).as_posix()) not in GENERATED_IGNORED_FILES
        )
    entries = {}
    for rel in sorted(rels):
        if (root / rel).exists() or rel in (PLAYBOOK_FILE,):
            entries[rel] = _hash_entry(root, rel)
    return entries


def collect_git_trees(root: Path) -> dict:
    trees = {}
    for spec in EVAL_TREES:
        tree = _git(root, "rev-parse", f"HEAD:{spec}")
        if tree:
            trees[spec] = tree
    return trees


def collect_prompts() -> dict:
    """Cùng hash mà llm.py ghi vào provenance, tính bằng chính hàm của llm.py nếu import được."""
    if str(AI_MODULE) not in sys.path:
        sys.path.insert(0, str(AI_MODULE))
    try:
        import llm
    except Exception as exc:  # thiếu ollama/chromadb... không được làm hỏng manifest
        return unavailable(f"không import được ai_module/llm.py: {type(exc).__name__}")
    out: dict[str, Any] = {"prompt_version": llm.SOC_PROMPT_VERSION,
                           "ollama_options": dict(llm.OLLAMA_OPTIONS)}
    try:
        out["system_prompt_sha256"] = {
            f"{scope}/{lang}": llm._prompt_sha256(llm.build_soc_system_prompt(scope, lang))
            for scope in ("alert", "window", "ip_profile") for lang in sorted(llm.SUPPORTED_LANGUAGES)
        }
        out["output_schema_sha256"] = {
            "alert": llm._schema_sha256(llm.OUTPUT_SCHEMA),
            "window": llm._schema_sha256(llm.WINDOW_OUTPUT_SCHEMA),
            "ip_profile": llm._schema_sha256(llm.IP_PROFILE_OUTPUT_SCHEMA),
        }
    except Exception as exc:
        out["system_prompt_sha256"] = unavailable(type(exc).__name__)
    try:
        import playbooks
        out["playbook_versions"] = {
            "prompt": playbooks.PLAYBOOK_PROMPT_VERSION, "signals": playbooks.PLAYBOOK_SIGNALS_VERSION,
            "policy": playbooks.PLAYBOOK_POLICY_VERSION,
        }
    except Exception as exc:
        out["playbook_versions"] = unavailable(type(exc).__name__)
    return out


def collect_kb_versions() -> dict:
    """Phiên bản corpus/index RAG; đọc hằng số từ nguồn nếu không import được rag.py (thiếu chromadb)."""
    names = ("INDEX_SCHEMA_VERSION", "CORPUS_FORMAT_VERSION", "COLLECTION_DISTANCE_SPACE",
             "RETRIEVAL_POLICY_VERSION", "DEFAULT_RELEVANCE_THRESHOLD",
             "MAX_CONTEXT_DOCUMENT_CHARS", "MAX_SECTION_CHUNKS")
    try:
        text = (AI_MODULE / "rag.py").read_text(encoding="utf-8")
    except OSError as exc:
        return unavailable(f"không đọc được rag.py: {type(exc).__name__}")
    out = {}
    for name in names:
        match = re.search(rf"^{name}\s*=\s*(.+?)\s*$", text, re.M)
        if match:
            try:
                out[name] = json.loads(match.group(1).replace("'", '"'))
            except ValueError:
                out[name] = match.group(1)
    return out


# --------------------------------------------------------------------------- config

def load_config_raw(config_path: Path | None, root: Path) -> tuple[dict | None, str, str | None]:
    """Trả (cfg, nhãn nguồn, lỗi). Ưu tiên config.yaml (gitignored), sau đó config.example.yaml."""
    candidates = [Path(config_path)] if config_path else [
        root / "ai_module" / "config.yaml", root / "ai_module" / "config.example.yaml"]
    for path in candidates:
        if path.exists():
            try:
                cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                return None, path.name, f"không đọc được config: {type(exc).__name__}"
            return (cfg if isinstance(cfg, dict) else None), path.name, None if isinstance(cfg, dict) else "config không phải object"
    return None, "none", "không có config.yaml hoặc config.example.yaml"


def collect_config(cfg: dict | None, source: str, error: str | None) -> dict:
    if cfg is None:
        return unavailable(error or "no config")
    safe = sanitize_config(cfg)
    summary = {
        "source_file": source,
        "sanitized_sha256": sha256_text(canonical_json(safe)),
        "ollama": {k: safe.get("ollama", {}).get(k) for k in ("model", "allow_remote", "analysis")
                   if isinstance(safe.get("ollama"), dict) and k in safe["ollama"]},
        "wazuh_indexer": {k: v for k, v in (safe.get("wazuh_indexer") or {}).items()
                          if k in ("port", "protocol", "verify_ssl", "timeout")},
        "extractor_fields": (safe.get("extractor") or {}).get("fields"),
        "rag": safe.get("rag"),
        "playbooks": safe.get("playbooks"),
    }
    return summary


# --------------------------------------------------------------------------- ollama

def _is_loopback(host: str | None) -> bool:
    return (host or "").lower() in {"localhost", "127.0.0.1", "::1"}


def _ollama_base_url(cfg: dict | None) -> str:
    url = ((cfg or {}).get("ollama") or {}).get("base_url") if isinstance((cfg or {}).get("ollama"), dict) else None
    return url if isinstance(url, str) and url else DEFAULT_OLLAMA_URL


def collect_ollama(base_url: str, models: list[str]) -> dict:
    parts = urlsplit(base_url)
    shown_host = parts.hostname if _is_loopback(parts.hostname) else OLLAMA_HOST_PLACEHOLDER
    port = f":{parts.port}" if parts.port else ""
    out: dict[str, Any] = {"base_url": f"{parts.scheme or 'http'}://{shown_host}{port}"}
    root_url = f"{parts.scheme or 'http'}://{parts.netloc.rpartition('@')[2]}"
    try:
        version = requests.get(f"{root_url}/api/version", timeout=HTTP_TIMEOUT)
        version.raise_for_status()
        out["version"] = version.json().get("version")
    except Exception as exc:
        out["version"] = unavailable(type(exc).__name__)
    try:
        tags = requests.get(f"{root_url}/api/tags", timeout=HTTP_TIMEOUT)
        tags.raise_for_status()
        listed = tags.json().get("models", [])
        by_name = {}
        for entry in listed if isinstance(listed, list) else []:
            if isinstance(entry, dict):
                for key in ("name", "model"):
                    if isinstance(entry.get(key), str):
                        by_name.setdefault(entry[key], entry)
        result = {}
        for name in models:
            entry = by_name.get(name) or by_name.get(f"{name}:latest")
            if entry is None:
                result[name] = unavailable("model không có trong /api/tags")
                continue
            details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
            result[name] = {
                "digest": entry.get("digest"),
                "parameter_size": details.get("parameter_size"),
                "quantization_level": details.get("quantization_level"),
                "family": details.get("family"),
                "format": details.get("format"),
                "size_bytes": entry.get("size"),
            }
        out["models"] = result
    except Exception as exc:
        out["models"] = {name: unavailable(type(exc).__name__) for name in models}
    return out


# --------------------------------------------------------------------------- indexer

def collect_indexer(cfg: dict | None) -> dict:
    idx = (cfg or {}).get("wazuh_indexer") if isinstance((cfg or {}).get("wazuh_indexer"), dict) else None
    if not idx:
        return unavailable("thiếu section wazuh_indexer trong config")
    out: dict[str, Any] = {
        "base_url": f"{idx.get('protocol', 'https')}://{INDEXER_HOST_PLACEHOLDER}:{idx.get('port')}",
        "index_pattern": ALERT_INDEX_PATTERN,
        "timezone": {"manifest_clock": "UTC", "app_timestamps": "UTC (dashboard_time.format_utc)"},
    }
    password = idx.get("password")
    if not idx.get("user") or not isinstance(password, str) or password in PLACEHOLDER_PASSWORDS:
        out.update(unavailable("credential Indexer chưa cấu hình (user/password thiếu hoặc là placeholder)"))
        return out
    try:
        if str(AI_MODULE) not in sys.path:
            sys.path.insert(0, str(AI_MODULE))
        import reader
        run_cfg = {"wazuh_indexer": {**idx, "timeout": HTTP_TIMEOUT}}
        info = reader._indexer_json(requests.get, run_cfg, "/")
    except Exception as exc:  # reader.IndexerSearchError đã bỏ URL/body; chỉ ghi tên lỗi + lý do ngắn
        out.update(unavailable(f"{type(exc).__name__}: {exc}"[:200]))
        return out
    version = info.get("version", {}) if isinstance(info, dict) else {}
    out["version"] = version.get("number")
    out["distribution"] = version.get("distribution")
    out["lucene_version"] = version.get("lucene_version")
    try:
        mapping = reader._indexer_json(requests.get, run_cfg, f"/{ALERT_INDEX_PATTERN}/_mapping/field/timestamp,@timestamp")
        fields = {}
        for index_name in sorted(mapping if isinstance(mapping, dict) else {}):
            for field, spec in (mapping[index_name].get("mappings") or {}).items():
                leaf = (spec.get("mapping") or {}).get(field.rpartition(".")[2]) or {}
                fields.setdefault(field, canonical_json({k: leaf.get(k) for k in ("type", "format")}))
        out["timestamp_mapping"] = {"fields": {k: json.loads(v) for k, v in sorted(fields.items())},
                                    "sha256": sha256_text(canonical_json(fields))}
    except Exception as exc:
        out["timestamp_mapping"] = unavailable(f"{type(exc).__name__}: {exc}"[:200])
    return out


def collect_test_lock(root: Path) -> dict:
    lock_path = root / "eval" / "test_set_lock.json"
    if not lock_path.exists():
        return unavailable("không có eval/test_set_lock.json")
    try:
        if str(root / "eval") not in sys.path:
            sys.path.insert(0, str(root / "eval"))
        import verify_test_lock
        failures, notes = verify_test_lock.verify(verify_test_lock.load_lock(lock_path), root=root)
    except Exception as exc:
        return unavailable(f"không chạy được verify_test_lock: {type(exc).__name__}")
    return {"failures": len(failures), "ok": sum(n.startswith("OK") for n in notes),
            "missing_local": sum(n.startswith("MISSING") for n in notes)}


# --------------------------------------------------------------------------- build / verify

def build_manifest(root: Path = ROOT, *, purpose: str, operator: str | None = None,
                   models: list[str] | None = None, config_path: Path | None = None,
                   browser: str | None = None, now: datetime | None = None) -> dict:
    root = Path(root)
    cfg, source, error = load_config_raw(config_path, root)
    embedding = ((cfg or {}).get("rag") or {}).get("embedding_model") if isinstance((cfg or {}).get("rag"), dict) else None
    wanted = list(dict.fromkeys(models or DEFAULT_MODELS))
    embedding = embedding or DEFAULT_EMBEDDING_MODEL
    if embedding not in wanted:
        wanted.append(embedding)
    created = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    manifest: dict[str, Any] = {
        "manifest_version": MANIFEST_VERSION,
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "purpose": purpose,
        "operator": operator,
        "git": collect_git(root),
        "runtime": collect_runtime(browser),
        "files": {"normalization": "crlf_to_lf for text files", "entries": collect_files(root),
                  "git_trees": collect_git_trees(root)},
        "prompts": collect_prompts(),
        "kb": collect_kb_versions(),
        "config": collect_config(cfg, source, error),
        "ollama": collect_ollama(_ollama_base_url(cfg), wanted),
        "indexer": collect_indexer(cfg),
        "test_lock": collect_test_lock(root),
    }
    manifest = scrub(manifest, _collect_sensitive_values(cfg))
    manifest["manifest_sha256"] = manifest_digest(manifest)
    return manifest


def verify_manifest(manifest: dict, root: Path = ROOT, *, check_services: bool = False,
                    config_path: Path | None = None, manifest_path: Path | None = None) -> tuple[list[str], list[str]]:
    """Trả (drift, notes). drift rỗng nghĩa là repo khớp manifest."""
    root = Path(root)
    drift: list[str] = []
    notes: list[str] = []
    if manifest.get("manifest_sha256") != manifest_digest(manifest):
        drift.append("manifest_sha256: manifest đã bị sửa sau khi ghi")
    git = manifest.get("git") or {}
    now_git = collect_git(root)
    if "head" in git:
        if now_git.get("head") != git["head"]:
            allowed = set()
            rel_manifest = None
            if manifest_path is not None:
                try:
                    rel_manifest = Path(manifest_path).resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel_manifest = None
                if rel_manifest:
                    allowed = {*MANIFEST_PUBLICATION_FILES, rel_manifest}
            changed = _git(root, "diff", "--name-only", f"{git['head']}..{now_git.get('head')}")
            changed_paths = {line.strip() for line in (changed or "").splitlines() if line.strip()}
            if (
                not _git_is_ancestor(root, git["head"], str(now_git.get("head")))
                or not allowed
                or not changed_paths
                or not changed_paths.issubset(allowed)
                or rel_manifest not in changed_paths
            ):
                drift.append(f"git.head: {git['head'][:12]} -> {str(now_git.get('head'))[:12]}")
            else:
                notes.append("git.head: chấp nhận publication commit chỉ gồm manifest và ledger")
        if now_git.get("dirty") and not git.get("dirty"):
            drift.append(f"git.dirty: working tree có thay đổi {now_git.get('modified_tracked_files')}")
    else:
        notes.append("manifest không có git.head, bỏ qua")
    entries = (manifest.get("files") or {}).get("entries") or {}
    for rel, expected in sorted(entries.items()):
        want = expected.get("sha256") if isinstance(expected, dict) else None
        if want is None:
            notes.append(f"{rel}: lúc ghi không có hash, bỏ qua")
            continue
        path = root / rel
        if rel in GENERATED_IGNORED_FILES:
            if path.exists():
                notes.append(f"{rel}: file generated bị ignore, bỏ qua kiểm hash legacy")
            else:
                notes.append(f"{rel}: file generated bị ignore không có trong clone, bỏ qua")
            continue
        if not path.exists():
            drift.append(f"{rel}: file không còn tồn tại")
            continue
        have = sha256_file(path)
        if have != want:
            drift.append(f"{rel}: sha256 {want[:12]} -> {have[:12]}")
    # Manifest cũ (trước #62) không có entry cho file mới được theo dõi: ghi chú, không coi là drift.
    for rel in sorted(set(collect_files(root)) - set(entries)):
        notes.append(f"{rel}: manifest không có entry (ghi trước khi theo dõi file này), không kiểm drift")
    for spec, want in sorted(((manifest.get("files") or {}).get("git_trees") or {}).items()):
        have = _git(root, "rev-parse", f"HEAD:{spec}")
        if have != want:
            drift.append(f"{spec}: git tree {want[:12]} -> {str(have)[:12]}")
    prompts = manifest.get("prompts") or {}
    if "system_prompt_sha256" in prompts:
        now_prompts = collect_prompts()
        for key in ("prompt_version", "system_prompt_sha256", "output_schema_sha256", "playbook_versions"):
            if prompts.get(key) != now_prompts.get(key):
                drift.append(f"prompts.{key}: khác manifest")
    if check_services:
        cfg, _, _ = load_config_raw(config_path, root)
        recorded_ollama = manifest.get("ollama") or {}
        recorded_version = recorded_ollama.get("version")
        recorded = (manifest.get("ollama") or {}).get("models") or {}
        live = collect_ollama(_ollama_base_url(cfg), list(recorded))
        live_version = live.get("version")
        if isinstance(recorded_version, str):
            if isinstance(live_version, dict):
                drift.append(f"ollama.version: unavailable ({live_version.get('reason', 'unknown')})")
            elif live_version != recorded_version:
                drift.append(f"ollama.version: {recorded_version} -> {live_version}")
        elif isinstance(recorded_version, dict) and recorded_version.get("status") == "unavailable":
            drift.append("ollama.version: manifest ghi unavailable")
        elif recorded_version is not None:
            drift.append("ollama.version: manifest có giá trị không hợp lệ")
        if isinstance(live_version, dict):
            notes.append("ollama: không truy cập được, bỏ qua kiểm digest model")
        else:
            for name, spec in recorded.items():
                if isinstance(spec, dict) and spec.get("status") == "unavailable":
                    drift.append(f"ollama.models.{name}: manifest ghi unavailable")
                elif isinstance(spec, dict) and spec.get("digest"):
                    now_spec = (live.get("models") or {}).get(name) or {}
                    if now_spec.get("digest") != spec["digest"]:
                        drift.append(f"ollama.models.{name}.digest: {str(spec['digest'])[:12]} -> {str(now_spec.get('digest'))[:12]}")
        recorded_indexer = manifest.get("indexer") or {}
        live_indexer = collect_indexer(cfg)
        if isinstance(recorded_indexer.get("version"), str):
            if live_indexer.get("status") == "unavailable":
                drift.append(f"indexer: unavailable ({live_indexer.get('reason', 'unknown')})")
            elif live_indexer.get("version") != recorded_indexer["version"]:
                drift.append(f"indexer.version: {recorded_indexer['version']} -> {live_indexer.get('version')}")
        elif recorded_indexer.get("status") == "unavailable":
            drift.append("indexer: manifest ghi unavailable")
        recorded_mapping = recorded_indexer.get("timestamp_mapping")
        if isinstance(recorded_mapping, dict) and isinstance(recorded_mapping.get("sha256"), str):
            live_mapping = live_indexer.get("timestamp_mapping") if isinstance(live_indexer, dict) else None
            if not isinstance(live_mapping, dict) or not isinstance(live_mapping.get("sha256"), str):
                drift.append("indexer.timestamp_mapping: unavailable")
            elif live_mapping.get("sha256") != recorded_mapping["sha256"]:
                drift.append(
                    "indexer.timestamp_mapping.sha256: "
                    f"{recorded_mapping['sha256'][:12]} -> {str(live_mapping.get('sha256'))[:12]}"
                )
    return drift, notes


def default_out_path(root: Path, now: datetime | None = None) -> Path:
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path(root) / "eval" / "manifests" / f"manifest-{stamp}.json"


def write_manifest(manifest: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Ghi/kiểm manifest tái lập trước held-out")
    parser.add_argument("--purpose", help="Mục đích, ví dụ freeze-before-heldout")
    parser.add_argument("--operator", help="Người chạy (tùy chọn)")
    parser.add_argument("--model", action="append", dest="models", help="Model Ollama cần ghi digest (lặp được)")
    parser.add_argument("--browser", help="Trình duyệt dùng cho dashboard, ví dụ 'Chrome 131' (không tự dò)")
    parser.add_argument("--config", help="Đường dẫn config YAML (mặc định ai_module/config.yaml)")
    parser.add_argument("--out", help="File đầu ra (mặc định eval/manifests/manifest-<UTC>.json)")
    parser.add_argument("--verify", metavar="PATH", help="Kiểm drift so với manifest đã ghi (exit 1 nếu drift)")
    parser.add_argument("--check-services", action="store_true", help="Với --verify: so cả digest model Ollama")
    args = parser.parse_args(argv)
    config_path = Path(args.config) if args.config else None

    if args.verify:
        try:
            manifest = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Không đọc được manifest: {type(exc).__name__}", file=sys.stderr)
            return 2
        drift, notes = verify_manifest(manifest, ROOT, check_services=args.check_services,
                                       config_path=config_path, manifest_path=Path(args.verify))
        for note in notes:
            print(f"NOTE  {note}")
        for item in drift:
            print(f"DRIFT {item}")
        print("FREEZE OK: không có drift" if not drift else f"FREEZE BROKEN: {len(drift)} drift")
        return 1 if drift else 0

    if not args.purpose:
        parser.error("--purpose là bắt buộc khi ghi manifest")
    manifest = build_manifest(ROOT, purpose=args.purpose, operator=args.operator, models=args.models,
                              config_path=config_path, browser=args.browser)
    out = Path(args.out) if args.out else default_out_path(ROOT)
    write_manifest(manifest, out)
    print(f"Đã ghi {out} (manifest_sha256={manifest['manifest_sha256']})")
    for section in ("ollama", "indexer", "prompts"):
        part = manifest.get(section)
        if isinstance(part, dict) and part.get("status") == "unavailable":
            print(f"WARN  {section}: unavailable ({part.get('reason')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
