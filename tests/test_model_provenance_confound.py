import os, sys, json, pytest, urllib.request, urllib.error

# Models used by the tests in this file.
_REQUIRED_MODELS = {"qwen2.5:7b", "CyberCrew/notmythos-8b"}


def _ollama_reachable() -> bool:
    """Return True when the local Ollama API responds within 2 s."""
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/tags",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2):
            return True
    except (urllib.error.URLError, OSError):
        return False


def _normalize_model_name(name: str) -> str:
    """Add the implicit ``:latest`` tag when the last path segment has no tag.

    Ollama lists an untagged pull as ``<name>:latest``.  A ``:`` in a host
    prefix (``host:5000/ns/model``) is not a tag, so only the part after the
    last ``/`` is inspected.
    """
    last = name.rsplit("/", 1)[-1]
    return name if ":" in last else f"{name}:latest"


def _missing_models(needed: set[str], installed: set[str]) -> set[str]:
    """Return the names in *needed* with no match in *installed* (pure)."""
    have = {_normalize_model_name(n) for n in installed if n}
    return {n for n in needed if _normalize_model_name(n) not in have}


def _ollama_has_models(needed: set[str]) -> tuple[bool, set[str]]:
    """Check whether *needed* models are pulled.  Returns (ok, missing)."""
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/tags",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        installed = {m.get("name", m.get("model", "")) for m in body.get("models", [])}
        missing = _missing_models(needed, installed)
        return len(missing) == 0, missing
    except (urllib.error.URLError, OSError, json.JSONDecodeError, KeyError):
        return False, needed


def test_model_provenance_and_parameters():
    """Live check of model specs against the local Ollama.

    On 2026-12-01 the dashboard /api/models reported
    CyberCrew/notmythos-8b:latest with parameter_size 3.2B while the model is
    named 8B.  This live test exists to catch such confounds, so a live FAIL
    is a finding to record, not something to hide or loosen.
    """
    if not _ollama_reachable():
        pytest.skip("Ollama not running on localhost:11434 (timeout 2 s)")
    ok, missing = _ollama_has_models(_REQUIRED_MODELS)
    if not ok:
        pytest.skip(f"Ollama running but required model(s) not pulled: {missing}")

    url = "http://127.0.0.1:11434/api/show"

    # 1. Verify qwen2.5:7b specs
    req = urllib.request.Request(url, data=json.dumps({"model": "qwen2.5:7b"}).encode("utf-8"), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        details = data.get("details", {})
        assert details.get("family") == "qwen2"
        assert details.get("quantization_level") == "Q4_K_M"
        assert "7.6B" in details.get("parameter_size", "") or "7B" in details.get("parameter_size", "")

    # 2. Verify notmythos-8b true specs
    req = urllib.request.Request(url, data=json.dumps({"model": "CyberCrew/notmythos-8b"}).encode("utf-8"), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        details = data.get("details", {})
        assert details.get("family") == "llama"
        assert details.get("quantization_level") == "Q4_K_M"
        # Confirm that despite the tag -8b, the true parameter size is 3.2B
        assert "3.2B" in details.get("parameter_size", "") or "3B" in details.get("parameter_size", "")

def test_dinhchinh_document_exists():
    doc_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "SoLieuC4_DinhChinh.md")
    assert os.path.exists(doc_path)
    with open(doc_path, encoding="utf-8") as f:
        content = f.read()
    assert "L??ng t? h?a (Quantization)" in content
    assert "Y?U T? G?Y NHI?U (CONFOUNDING FACTORS)" in content
    assert "3.2B" in content
    assert "7.6B" in content


# ---- unit tests for name matching (no network) ----

def test_untagged_required_matches_latest_installed():
    assert _missing_models({"CyberCrew/notmythos-8b"}, {"CyberCrew/notmythos-8b:latest"}) == set()


def test_tagged_exact_matches():
    assert _missing_models({"qwen2.5:7b"}, {"qwen2.5:7b", "other:latest"}) == set()


def test_different_tag_is_missing():
    assert _missing_models({"qwen2.5:7b"}, {"qwen2.5:3b"}) == {"qwen2.5:7b"}
    assert _missing_models({"CyberCrew/notmythos-8b"}, {"CyberCrew/notmythos-8b:q4"}) == {"CyberCrew/notmythos-8b"}


def test_host_prefixed_names_unaffected():
    assert _normalize_model_name("host:5000/ns/model") == "host:5000/ns/model:latest"
    assert _normalize_model_name("host:5000/ns/model:7b") == "host:5000/ns/model:7b"
    assert _missing_models({"host:5000/ns/model:7b"}, {"host:5000/ns/model:7b"}) == set()
    assert _missing_models({"host:5000/ns/model:7b"}, {"host:5000/ns/model:latest"}) == {"host:5000/ns/model:7b"}


def test_ollama_has_models_uses_tags_response(monkeypatch):
    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self):
            return json.dumps({"models": [{"name": "qwen2.5:7b"}, {"name": "CyberCrew/notmythos-8b:latest"}]}).encode()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Resp())
    assert _ollama_has_models(_REQUIRED_MODELS) == (True, set())
