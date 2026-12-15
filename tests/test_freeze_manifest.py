import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import freeze_manifest as fm  # noqa: E402

NOW = datetime(2026, 12, 2, 1, 2, 3, tzinfo=timezone.utc)
FAKE_IP = "10.20.30.40"
FAKE_PASSWORD = "S3cretPassw0rd!"
FAKE_USER = "svc-indexer-admin"


def _make_root(tmp_path):
    root = tmp_path / "repo"
    (root / "ai_module" / "rag_data").mkdir(parents=True)
    (root / "infra" / "wazuh" / "rules").mkdir(parents=True)
    (root / "ai_module" / "rag_data" / "playbooks.yaml").write_text("a: 1\n", encoding="utf-8")
    (root / "ai_module" / "rag_data" / "wazuh_rules.json").write_text("{}", encoding="utf-8")
    (root / "infra" / "wazuh" / "rules" / "r.xml").write_text("<group/>\n", encoding="utf-8")
    return root


def _write_config(root, **overrides):
    cfg = {
        "wazuh_indexer": {"host": FAKE_IP, "port": 9200, "protocol": "https", "user": FAKE_USER,
                          "password": FAKE_PASSWORD, "verify_ssl": True, "timeout": 30},
        "ollama": {"base_url": f"http://{FAKE_IP}:11434", "model": "qwen2.5:7b"},
        "rag": {"embedding_model": "nomic-embed-text"},
        "extractor": {"fields": ["rule.id"]},
        "notifications": {"telegram": {"token_env": "X", "bot_token": "123456:ABCDEFsecret"}},
    }
    cfg.update(overrides)
    import yaml
    path = root / "ai_module" / "config.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return path


class _Resp:
    def __init__(self, payload, status=200):
        self._payload, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("boom")

    def json(self):
        return self._payload


def _down(*args, **kwargs):
    raise requests.ConnectionError(f"cannot reach {FAKE_IP}")


def _fake_get(url, **kwargs):
    if url.endswith("/api/version"):
        return _Resp({"version": "0.5.7"})
    if url.endswith("/api/tags"):
        return _Resp({"models": [
            {"name": "qwen2.5:7b", "model": "qwen2.5:7b", "digest": "abc123def456", "size": 4700000000,
             "details": {"parameter_size": "7.6B", "quantization_level": "Q4_K_M", "family": "qwen2", "format": "gguf"}},
            {"name": "nomic-embed-text:latest", "digest": "0a109f422b47",
             "details": {"parameter_size": "137M", "quantization_level": "F16"}},
        ]})
    if url.endswith("/_mapping/field/timestamp,@timestamp"):
        return _Resp({"wazuh-alerts-4.x-2026.12.01": {"mappings": {"timestamp": {
            "full_name": "timestamp", "mapping": {"timestamp": {"type": "date", "format": "strict_date_optional_time"}}}}}})
    return _Resp({"name": "node-host-1", "version": {"number": "2.13.0", "distribution": "opensearch",
                                                    "lucene_version": "9.10.0"}})


def test_hashing_is_deterministic_and_crlf_normalized(tmp_path):
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    a.write_bytes(b"x: 1\r\ny: 2\r\n")
    b.write_bytes(b"x: 1\ny: 2\n")
    assert fm.sha256_file(a) == fm.sha256_file(b) == fm.sha256_file(a)
    b.write_bytes(b"x: 1\ny: 3\n")
    assert fm.sha256_file(a) != fm.sha256_file(b)


def test_manifest_sha256_stable_and_detects_edit(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    m1 = fm.build_manifest(root, purpose="t", now=NOW)
    m2 = fm.build_manifest(root, purpose="t", now=NOW)
    assert m1 == m2 and m1["manifest_sha256"] == fm.manifest_digest(m1)
    assert list(m1)[-1] == "manifest_sha256" and m1["created_at"] == "2026-12-02T01:02:03Z"
    tampered = {**m1, "purpose": "other"}
    assert fm.manifest_digest(tampered) != m1["manifest_sha256"]


def test_sanitization_removes_ip_password_user(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    cfg_path = _write_config(root)
    monkeypatch.setattr(requests, "get", _fake_get)
    manifest = fm.build_manifest(root, purpose="t", operator="tester", config_path=cfg_path, now=NOW)
    text = json.dumps(manifest, ensure_ascii=False)
    for forbidden in (FAKE_IP, FAKE_PASSWORD, FAKE_USER, "ABCDEFsecret", "node-host-1"):
        assert forbidden not in text
    assert fm.OLLAMA_HOST_PLACEHOLDER in manifest["ollama"]["base_url"]
    assert fm.INDEXER_HOST_PLACEHOLDER in manifest["indexer"]["base_url"]


def test_scrub_final_step():
    data = {"a": "host 192.168.1.5 and 8.8.8.8", "password": "x", "nested": {"api_key": "k", "v": "2.13.0.1 s3cr3tvalue"},
            "ver": "4.9.0", "hash": "a" * 64}
    out = fm.scrub(data, extra_secrets=["s3cr3tvalue"])
    assert "192.168" not in json.dumps(out) and "8.8.8.8" not in json.dumps(out)
    assert out["password"] == "<REDACTED>" and out["nested"]["api_key"] == "<REDACTED>"
    assert "s3cr3tvalue" not in json.dumps(out) and out["ver"] == "4.9.0" and out["hash"] == "a" * 64


def test_services_down_record_unavailable(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    cfg_path = _write_config(root)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", config_path=cfg_path, now=NOW)
    assert manifest["ollama"]["version"]["status"] == "unavailable"
    assert manifest["ollama"]["models"]["qwen2.5:7b"]["status"] == "unavailable"
    assert manifest["indexer"]["status"] == "unavailable"
    assert FAKE_IP not in json.dumps(manifest)


def test_indexer_without_credentials_and_no_config(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    cfg_path = _write_config(root, wazuh_indexer={"host": FAKE_IP, "port": 9200, "user": "u", "password": "CHANGE_ME"})
    m = fm.build_manifest(root, purpose="t", config_path=cfg_path, now=NOW)
    assert m["indexer"]["status"] == "unavailable" and "credential" in m["indexer"]["reason"]
    m = fm.build_manifest(root, purpose="t", config_path=tmp_path / "missing.yaml", now=NOW)
    assert m["config"]["status"] == "unavailable" and m["indexer"]["status"] == "unavailable"
    assert m["ollama"]["base_url"] == "http://localhost:11434"


def test_ollama_digest_and_indexer_version_captured(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    cfg_path = _write_config(root)
    monkeypatch.setattr(requests, "get", _fake_get)
    manifest = fm.build_manifest(root, purpose="t", config_path=cfg_path, models=["qwen2.5:7b"], now=NOW)
    ollama = manifest["ollama"]
    assert ollama["version"] == "0.5.7"
    assert ollama["models"]["qwen2.5:7b"]["digest"] == "abc123def456"
    assert ollama["models"]["qwen2.5:7b"]["quantization_level"] == "Q4_K_M"
    assert ollama["models"]["nomic-embed-text"]["digest"] == "0a109f422b47"
    assert manifest["indexer"]["version"] == "2.13.0" and manifest["indexer"]["distribution"] == "opensearch"
    assert manifest["indexer"]["timestamp_mapping"]["fields"]["timestamp"]["type"] == "date"


def test_file_entries_cover_playbook_and_rules(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    entries = fm.build_manifest(root, purpose="t", now=NOW)["files"]["entries"]
    assert "ai_module/rag_data/playbooks.yaml" in entries and "infra/wazuh/rules/r.xml" in entries
    assert "ai_module/rag_data/wazuh_rules.json" in entries


def test_file_entries_skip_ignored_generated_playbook_kb(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    generated = root / "ai_module" / "rag_data" / "elastic_playbooks.json"
    generated.write_text("[]\n", encoding="utf-8")
    monkeypatch.setattr(requests, "get", _down)
    entries = fm.build_manifest(root, purpose="t", now=NOW)["files"]["entries"]
    assert "ai_module/rag_data/elastic_playbooks.json" not in entries


def test_collect_git_keeps_first_character_of_modified_path(monkeypatch, tmp_path):
    values = {
        ("rev-parse", "HEAD"): "abc123",
        ("status", "--porcelain", "-uno"): "M  CHANGELOG.md\n M HANDOFF.md\n",
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "origin/main"): "abc123",
    }
    monkeypatch.setattr(fm, "_git", lambda root, *args: values.get(args))
    assert fm.collect_git(tmp_path)["modified_tracked_files"] == ["CHANGELOG.md", "HANDOFF.md"]


def test_git_status_preserves_porcelain_prefix(monkeypatch, tmp_path):
    class _Done:
        stdout = b" M CHANGELOG.md\n M HANDOFF.md\n"

    monkeypatch.setattr(fm.subprocess, "run", lambda *args, **kwargs: _Done())
    assert fm._git(tmp_path, "status", "--porcelain", "-uno") == " M CHANGELOG.md\n M HANDOFF.md"


def test_verify_detects_modified_playbook(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    drift, _ = fm.verify_manifest(manifest, root)
    assert not [d for d in drift if d.startswith("ai_module/rag_data") or d.startswith("infra")]
    (root / "ai_module" / "rag_data" / "playbooks.yaml").write_text("a: 2\n", encoding="utf-8")
    drift, _ = fm.verify_manifest(manifest, root)
    assert any(d.startswith("ai_module/rag_data/playbooks.yaml") for d in drift)
    (root / "infra" / "wazuh" / "rules" / "r.xml").unlink()
    drift, _ = fm.verify_manifest(manifest, root)
    assert any("r.xml: file không còn" in d for d in drift)


def test_verify_accepts_manifest_publication_commit(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["git"] = {"head": "old-head", "branch": "main", "dirty": False}
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    values = {
        ("rev-parse", "HEAD"): "new-head",
        ("status", "--porcelain", "-uno"): "",
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "origin/main"): "new-head",
        ("diff", "--name-only", "old-head..new-head"): "CHANGELOG.md\nHANDOFF.md\ndocs/bcbv-fact-sheet.md\neval/manifests/m.json\n",
    }
    monkeypatch.setattr(fm, "_git", lambda root, *args: values.get(args))
    monkeypatch.setattr(fm, "_git_is_ancestor", lambda *args: True)
    drift, notes = fm.verify_manifest(manifest, root, manifest_path=root / "eval" / "manifests" / "m.json")
    assert not any(item.startswith("git.head") for item in drift)
    assert any("publication commit" in note for note in notes)


def test_verify_rejects_code_change_after_manifest(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["git"] = {"head": "old-head", "branch": "main", "dirty": False}
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    values = {
        ("rev-parse", "HEAD"): "new-head",
        ("status", "--porcelain", "-uno"): "",
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "origin/main"): "new-head",
        ("diff", "--name-only", "old-head..new-head"): "CHANGELOG.md\neval/manifests/m.json\nscripts/freeze_manifest.py\n",
    }
    monkeypatch.setattr(fm, "_git", lambda root, *args: values.get(args))
    monkeypatch.setattr(fm, "_git_is_ancestor", lambda *args: True)
    drift, _ = fm.verify_manifest(manifest, root, manifest_path=root / "eval" / "manifests" / "m.json")
    assert any(item.startswith("git.head") for item in drift)


def test_verify_rejects_non_ancestor_publication_commit(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["git"] = {"head": "old-head", "branch": "main", "dirty": False}
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    values = {
        ("rev-parse", "HEAD"): "new-head",
        ("status", "--porcelain", "-uno"): "",
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "origin/main"): "new-head",
        ("diff", "--name-only", "old-head..new-head"): "CHANGELOG.md\nHANDOFF.md\neval/manifests/m.json\n",
    }
    monkeypatch.setattr(fm, "_git", lambda root, *args: values.get(args))
    monkeypatch.setattr(fm, "_git_is_ancestor", lambda *args: False)
    drift, _ = fm.verify_manifest(manifest, root, manifest_path=root / "eval" / "manifests" / "m.json")
    assert any(item.startswith("git.head") for item in drift)


def test_verify_ignores_legacy_missing_generated_kb(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["files"]["entries"]["ai_module/rag_data/elastic_playbooks.json"] = {"sha256": "legacy"}
    drift, notes = fm.verify_manifest(manifest, root)
    assert not any("elastic_playbooks" in item for item in drift)
    assert any("generated bị ignore" in note for note in notes)


def test_verify_ignores_legacy_present_generated_kb(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    generated = root / "ai_module" / "rag_data" / "elastic_playbooks.json"
    generated.write_text("[]\n", encoding="utf-8")
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["files"]["entries"]["ai_module/rag_data/elastic_playbooks.json"] = {"sha256": "legacy"}
    drift, notes = fm.verify_manifest(manifest, root)
    assert not any("elastic_playbooks" in item for item in drift)
    assert any("bị ignore, bỏ qua kiểm hash" in note for note in notes)


def test_verify_check_services_detects_ollama_version_and_unavailable(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["ollama"] = {"version": "0.40.19", "models": {"qwen2.5:7b": {"digest": "abc"}}}
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    monkeypatch.setattr(fm, "collect_ollama", lambda *args: {
        "version": "0.35.1",
        "models": {"qwen2.5:7b": {"digest": "abc"}},
    })
    drift, _ = fm.verify_manifest(manifest, root, check_services=True)
    assert any(item.startswith("ollama.version:") for item in drift)
    monkeypatch.setattr(fm, "collect_ollama", lambda *args: {
        "version": {"status": "unavailable", "reason": "timeout"},
        "models": {},
    })
    drift, _ = fm.verify_manifest(manifest, root, check_services=True)
    assert any(item.startswith("ollama.version: unavailable") for item in drift)


def test_verify_check_services_detects_indexer_version_mapping_and_unavailable(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["ollama"] = {"version": "0.40.19", "models": {"qwen2.5:7b": {"digest": "abc"}}}
    manifest["indexer"] = {
        "version": "7.10.2", "distribution": "opensearch", "lucene_version": "9.10.0",
        "timestamp_mapping": {"sha256": "mapping-a"},
    }
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    monkeypatch.setattr(fm, "collect_ollama", lambda *args: {
        "version": "0.40.19", "models": {"qwen2.5:7b": {"digest": "abc"}},
    })
    monkeypatch.setattr(fm, "collect_indexer", lambda *args: {
        "version": "7.10.3", "distribution": "opensearch", "lucene_version": "9.10.0",
        "timestamp_mapping": {"sha256": "mapping-b"},
    })
    drift, _ = fm.verify_manifest(manifest, root, check_services=True)
    assert any(item.startswith("indexer.version:") for item in drift)
    assert any(item.startswith("indexer.timestamp_mapping.sha256:") for item in drift)
    monkeypatch.setattr(fm, "collect_indexer", lambda *args: {
        "status": "unavailable", "reason": "timeout",
    })
    drift, _ = fm.verify_manifest(manifest, root, check_services=True)
    assert any(item.startswith("indexer: unavailable") for item in drift)
    assert any(item.startswith("indexer.timestamp_mapping: unavailable") for item in drift)


def test_verify_detects_edited_manifest_and_cli_exit_codes(tmp_path, monkeypatch, capsys):
    root = _make_root(tmp_path)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    manifest["purpose"] = "edited"
    drift, _ = fm.verify_manifest(manifest, root)
    assert any(d.startswith("manifest_sha256") for d in drift)
    assert fm.main(["--verify", str(tmp_path / "nope.json")]) == 2


def test_cli_writes_manifest_and_verify_ok_then_drift(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "get", _down)
    root = _make_root(tmp_path)
    monkeypatch.setattr(fm, "ROOT", root)
    out = tmp_path / "out" / "m.json"
    assert fm.main(["--purpose", "freeze-before-heldout", "--operator", "x", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["purpose"] == "freeze-before-heldout"
    assert b"\r" not in out.read_bytes()
    assert fm.main(["--verify", str(out)]) in (0, 1)  # git không có trong tmp root: chỉ cần không crash
    (root / "ai_module" / "rag_data" / "playbooks.yaml").write_text("changed\n", encoding="utf-8")
    assert fm.main(["--verify", str(out)]) == 1


def test_default_out_path_format(tmp_path):
    assert fm.default_out_path(tmp_path, NOW) == tmp_path / "eval" / "manifests" / "manifest-20261202T010203Z.json"


def test_real_repo_manifest_has_no_ip_and_covers_repo_files(monkeypatch):
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(ROOT, purpose="t", now=NOW)
    text = json.dumps(manifest)
    assert not fm.IPV4_RE.search(text.replace("<IP>", ""))
    assert "ai_module/rag_data/playbooks.yaml" in manifest["files"]["entries"]
    assert "ai_module/mitre_mapper.py" in manifest["files"]["entries"]
    assert any(k.startswith("infra/wazuh/rules/") for k in manifest["files"]["entries"])
    assert manifest["prompts"]["prompt_version"]


# --- #62: file quyết định kết quả cửa sổ/hiển thị phải nằm trong manifest -----------------

ISSUE62_FILES = (
    "ai_module/window_facts.py",
    "ai_module/auth_attempts.py",
    "ai_module/window_investigation.py",
    "ai_module/investigation_service.py",
    "ai_module/web/app.js",
    "ai_module/dashboard_time.py",
    "ai_module/dashboard_worker.py",
    "ai_module/dashboard_reports.py",
    "ai_module/main.py",
)


def _add_result_files(root):
    for rel in ISSUE62_FILES:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# {rel}\n", encoding="utf-8")


@pytest.mark.parametrize("rel", ISSUE62_FILES)
def test_issue62_result_file_hashed_and_edit_is_drift(tmp_path, monkeypatch, rel):
    root = _make_root(tmp_path)
    _add_result_files(root)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    assert rel in manifest["files"]["entries"]
    drift, _ = fm.verify_manifest(manifest, root)
    assert not [d for d in drift if d.startswith(rel)]
    (root / rel).write_text("# đã sửa\n", encoding="utf-8")
    drift, _ = fm.verify_manifest(manifest, root)
    assert [d for d in drift if d.startswith(f"{rel}: sha256")]


def test_issue62_legacy_manifest_without_new_entries_notes_not_drift(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    _add_result_files(root)
    monkeypatch.setattr(requests, "get", _down)
    manifest = fm.build_manifest(root, purpose="t", now=NOW)
    for rel in ISSUE62_FILES:
        manifest["files"]["entries"].pop(rel)
    manifest["manifest_sha256"] = fm.manifest_digest(manifest)
    drift, notes = fm.verify_manifest(manifest, root)
    assert not [d for d in drift if any(d.startswith(rel) for rel in ISSUE62_FILES)]
    for rel in ISSUE62_FILES:
        assert any(n.startswith(f"{rel}: manifest không có entry") for n in notes)
