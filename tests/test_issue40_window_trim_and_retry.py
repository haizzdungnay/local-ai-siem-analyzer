"""Tests for remaining #40 items: dpkg/PAM preservation, FIM hash stripping, FIM dir collapse, 1-shot retry & cloud review."""
import json
from types import SimpleNamespace

import analysis_service
from cloud_context import analyze_cloud_window
import context_budget
import llm


FIM_HASH_SAMPLE = (
    "File '/opt/app/bin/worker.py' modified Mode: realtime Changed attributes: size,inode,mtime,md5,sha1,sha256 "
    "Size changed from '3090' to '3141' "
    "Old md5sum was: '10e4adc653a9705e3fb55918972a1808' New md5sum is : '0dc57b95441a1a93852e6f8134096ef0' "
    "Old sha1sum was: '445139895c0de9e6a96b7005d80c2e8b116769c1' "
    "New sha1sum is : '3797d60b7f9c07449fb8357851e2a04d13c30ac0' "
    "Old sha256sum was: 'fc765710df4ff424926223f58b00c19adcce9ccae4632287b65ef2e0cb37aab3' "
    "New sha256sum is : '74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2'"
)


def _hit(rule_id, level, *, log="log", agent="victim-ubuntu", path="", ts="2026-12-01T12:50:00Z", syscheck=None):
    source = {
        "timestamp": ts,
        "rule": {"id": str(rule_id), "level": level, "description": f"rule {rule_id} desc"},
        "agent": {"id": "001", "name": agent},
        "full_log": log,
    }
    if syscheck is not None:
        source["syscheck"] = syscheck
    elif path:
        source["syscheck"] = {"path": path, "event": "modified"}
    return {"_index": "wazuh-alerts-test", "_id": f"id-{rule_id}-{path or level}-{ts}", "_source": source}


def test_explanatory_dpkg_and_pam_groups_preserved_when_trimmed():
    # 15 high-level FIM alerts + 2 low-level dpkg alerts (2902, 2904)
    hits = [
        _hit("550", 7, log=f"fim noise {i}", path=f"/var/cache/pkg/file-{i}.dat", ts=f"2026-12-01T12:50:{i:02d}Z")
        for i in range(15)
    ]
    hits.append(_hit("2902", 3, log="dpkg status installed openssl", ts="2026-12-01T12:50:20Z"))
    hits.append(_hit("2904", 3, log="dpkg half-configured openssl", ts="2026-12-01T12:50:21Z"))

    agg = analysis_service.aggregate_alerts(hits)
    prompt, cov = analysis_service.format_window_for_llm(agg, max_groups=5)
    assert cov["included_groups"] == 5
    assert cov["prompt_truncated"] is True
    assert "rule=2902;" in prompt
    assert "rule=2904;" in prompt
    assert "/var/cache/pkg/file-0.dat" in prompt  # #1 group still kept

    # Sudo 5402 + high-level noise + low-level PAM 5501/5502
    sudo_hits = [
        _hit("5402", 10, log="sudo: labuser : USER=root ; COMMAND=/usr/bin/id", ts="2026-12-01T12:50:00Z"),
        *[_hit("550", 7, log=f"noise {i}", path=f"/tmp/noise-{i}", ts=f"2026-12-01T12:50:{i + 1:02d}Z") for i in range(10)],
        _hit("5501", 3, log="sudo: pam_unix(sudo:session): session opened", ts="2026-12-01T12:50:00Z"),
        _hit("5502", 3, log="sudo: pam_unix(sudo:session): session closed", ts="2026-12-01T12:50:05Z"),
    ]
    sudo_agg = analysis_service.aggregate_alerts(sudo_hits)
    sudo_prompt, sudo_cov = analysis_service.format_window_for_llm(sudo_agg, max_groups=4)
    assert sudo_cov["included_groups"] == 4
    assert "rule=5402;" in sudo_prompt
    assert "rule=5501;" in sudo_prompt
    assert "rule=5502;" in sudo_prompt

    # Window without FIM or sudo keeps standard priority ordering
    ssh_only = [
        _hit("5760", 10, log="sshd failed", path="", ts="2026-12-01T12:50:00Z"),
        _hit("5710", 5, log="sshd invalid user", path="", ts="2026-12-01T12:50:01Z"),
        _hit("2902", 3, log="dpkg unrelated", path="", ts="2026-12-01T12:50:02Z"),
        _hit("5501", 3, log="pam unrelated", path="", ts="2026-12-01T12:50:03Z"),
    ]
    ssh_agg = analysis_service.aggregate_alerts(ssh_only)
    ssh_prompt, _ = analysis_service.format_window_for_llm(ssh_agg, max_groups=2)
    assert "rule=5760;" in ssh_prompt and "rule=5710;" in ssh_prompt
    assert "rule=2902;" not in ssh_prompt and "rule=5501;" not in ssh_prompt


def test_strip_fim_hashes_reduces_prompt_tokens_without_mutating_raw_aggregate():
    stripped = analysis_service.strip_fim_hashes_for_prompt(FIM_HASH_SAMPLE)
    assert "[hash_changed=true]" in stripped
    assert "10e4adc653a9705e3fb55918972a1808" not in stripped
    assert "74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2" not in stripped
    assert context_budget.estimate_tokens(stripped) * 2 < context_budget.estimate_tokens(FIM_HASH_SAMPLE)

    sudo_line = "sudo: labuser : USER=root ; COMMAND=/bin/cat /var/log/syslog"
    assert analysis_service.strip_fim_hashes_for_prompt(sudo_line) == sudo_line

    agg = analysis_service.aggregate_alerts([_hit("550", 7, log=FIM_HASH_SAMPLE, path="/opt/app/bin/worker.py")])
    prompt, _ = analysis_service.format_window_for_llm(agg)
    assert "[hash_changed=true]" in prompt
    assert "74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2" not in prompt
    # Raw sample_log inside aggregate stays intact for playbook signal evaluation and redaction
    assert "74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2" in agg["groups"][0]["sample_log"]


def test_collapse_fim_dir_bursts_keeps_sensitive_paths_and_accurate_coverage():
    hits = [
        _hit(
            "550", 5,
            log=f"File '/usr/share/doc/passwd/file-{i}.gz' modified Old md5sum was: '10e4adc653a9705e3fb55918972a1808'",
            path=f"/usr/share/doc/passwd/file-{i}.gz",
            ts=f"2026-12-01T12:50:{i % 10:02d}.000Z",
        )
        for i in range(20)
    ]
    hits.append(_hit("550", 12, log="File '/etc/sudoers.d/backdoor' modified", path="/etc/sudoers.d/backdoor", ts="2026-12-01T12:50:15Z"))

    agg = analysis_service.aggregate_alerts(hits)
    assert agg["total_groups"] == 21

    prompt, cov = analysis_service.format_window_for_llm(agg, max_groups=20, collapse_fim_dirs=True)
    assert "/etc/sudoers.d/backdoor" in prompt
    assert "path=/usr/share/doc/passwd/* (20 files)" in prompt
    assert "collapsed 20 FIM groups in /usr/share/doc/passwd" in prompt
    assert cov == {
        "included_groups": 21,
        "total_groups": 21,
        "represented_alerts": 21,
        "total_alerts": 21,
        "truncated": False,
        "prompt_truncated": False,
        "source_truncated": False,
        "unique_counts_approximate": False,
        "cardinality_precision_threshold": None,
    }


def test_one_shot_context_length_retry_succeeds_and_caps_at_one_retry(monkeypatch):
    valid_json = json.dumps({
        "summary": "Retried summary within context budget.",
        "key_findings": ["High FIM burst trimmed."],
        "severity": "medium",
        "mitre": [],
        "confidence": 80,
        "next_steps": ["Inspect alert."],
        "response_language": "en",
        "assessment_basis": {
            "observed_facts": ["Trimmed prompt submitted."],
            "inferences": ["Single retry succeeded."],
            "uncertainties": ["Some low-priority groups trimmed."],
            "limitations": ["Window evidence only."],
        },
    })
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *_: 16384)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *_: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())

    calls = []

    def chat_succeed_on_retry(base_url, timeout, **req):
        calls.append(len(req["messages"][1]["content"]))
        if len(calls) == 1:
            return {"done_reason": "context_length"}
        return {
            "model": "qwen2.5:7b",
            "done_reason": "stop",
            "prompt_eval_count": 400,
            "eval_count": 60,
            "message": {"content": valid_json},
        }

    monkeypatch.setattr(llm, "_ollama_window_chat", chat_succeed_on_retry)
    big_text = "group-line " * 800
    small_text = "group-line " * 100

    res, prov = llm.analyze_window(
        big_text,
        language="en",
        include_provenance=True,
        fit_prompt=lambda fits: small_text if fits(small_text) else None,
        min_output_tokens=1024,
    )
    assert len(calls) == 2 and calls[1] < calls[0]
    assert res["severity"] == "medium"
    assert prov["context_budget"]["status"] == "within_estimate"
    assert prov["context_budget"]["context_length_retry"] == "retried"

    # Never retries more than once even if second attempt also returns context_length
    calls.clear()
    monkeypatch.setattr(llm, "_ollama_window_chat", lambda *_a, **_k: calls.append(1) or {"done_reason": "context_length"})
    res2, prov2 = llm.analyze_window(
        big_text,
        language="en",
        include_provenance=True,
        fit_prompt=lambda fits: small_text if fits(small_text) else None,
        min_output_tokens=1024,
    )
    assert len(calls) == 2
    assert res2["severity"] == "unknown"
    assert prov2["context_budget"]["status"] == "input_over_budget"
    assert prov2["context_budget"]["context_length_retry"] == "retried"

    # No extra call when fit_prompt cannot shrink
    calls.clear()
    res3, prov3 = llm.analyze_window(
        big_text,
        language="en",
        include_provenance=True,
        fit_prompt=lambda _fits: None,
        min_output_tokens=1024,
    )
    assert len(calls) == 1
    assert prov3["context_budget"]["context_length_retry"] == "unreachable"


def test_cloud_estimator_v2_review_is_conservative_for_bpe_prompts():
    hex_heavy = FIM_HASH_SAMPLE * 2
    payload = json.dumps({
        "summary": "Cloud analysis ok.",
        "key_findings": ["FIM observed."],
        "severity": "low",
        "mitre": [],
        "confidence": 85,
        "next_steps": ["Verify change."],
        "response_language": "en",
        "assessment_basis": {
            "observed_facts": ["Hex hashes present."],
            "inferences": ["Package upgrade likely."],
            "uncertainties": ["None."],
            "limitations": ["Synthetic cloud check."],
        },
    })

    def transport(_req):
        yield {"choices": [{"delta": {"content": payload}}]}
        yield {"choices": [{"delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 180, "completion_tokens": 45}}

    res, prov = analyze_cloud_window(
        "Analyze concisely.",
        hex_heavy,
        model="cloud-bpe-mock",
        max_context_tokens=8192,
        max_output_tokens=1024,
        transport=transport,
        enabled=True,
    )
    assert res["severity"] == "low"
    budget = prov["context_budget"]
    assert budget["estimator"] == "utf8_digit_hex_v2"
    assert budget["status"] == "within_estimate"
    assert budget["estimated_message_count"] > budget["input_count"] * 2
    assert budget["prompt_count_below_estimate"] is True


def _valid_window_json(mitre=None):
    return json.dumps({
        "summary": "Simulated window analysis completed.",
        "key_findings": ["Observed activity in rendered window."],
        "severity": "medium",
        "mitre": mitre or [],
        "confidence": 80,
        "next_steps": ["Verify rendered groups."],
        "response_language": "en",
        "assessment_basis": {
            "observed_facts": ["Rendered prompt groups only."],
            "inferences": ["Bounded analysis."],
            "uncertainties": ["Trimmed tail excluded."],
            "limitations": ["Synthetic test."],
        },
    })


def test_end_to_end_double_fit_rag_and_context_length_retry_keeps_counts_non_negative(monkeypatch, tmp_path):
    hits = [
        _hit("550", 10, log="File '/opt/app/bin/main.py' modified", path="/opt/app/bin/main.py", ts="2026-12-01T12:50:00Z"),
        _hit("5710", 7, log="SSH invalid user probe " + ("x" * 1200), path="", ts="2026-12-01T12:50:05Z"),
    ]
    agg = analysis_service.aggregate_alerts(hits)

    def rag_query(rule_id, *_args, **_kwargs):
        refs = [
            {"source": "wazuh_rule", "reference_id": f"{rule_id}-a", "document_id": f"{rule_id}-a", "text": f"{rule_id} A " + ("r" * 1800)},
            {"source": "wazuh_rule", "reference_id": f"{rule_id}-b", "document_id": f"{rule_id}-b", "text": f"{rule_id} B " + ("r" * 1800)},
        ]
        return refs, {"status": "used"}

    calls = []

    def chat(_base_url, _timeout, **req):
        calls.append(len(req["messages"][1]["content"]))
        if len(calls) == 1:
            return {"done_reason": "context_length"}
        return {
            "model": "qwen2.5:7b",
            "done_reason": "stop",
            "prompt_eval_count": 350,
            "eval_count": 60,
            "message": {"content": _valid_window_json()},
        }

    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *_: 9000)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_window_chat", chat)
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 5200})

    svc = analysis_service.AnalysisService({
        "ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
        "extractor": {"fields": []},
        "rag": {"enabled": True, "data_dir": str(tmp_path)},
        "dashboard": {"min_output_tokens": 2048},
        "playbooks": {"enabled": False},
    })
    svc.rag = SimpleNamespace(query=rag_query)

    out = svc.analyze_aggregate(agg, "qwen2.5:7b", language="en")
    budget = out["provenance"]["context_budget"]
    rag_audit = out["provenance"]["rag"]
    assert len(calls) == 2 and calls[1] < calls[0]
    assert budget["context_length_retry"] == "retried"
    assert budget["output_fit_detail"]["reason"] == "reserve_output_tokens+context_length_retry"
    assert all(q["match_count"] >= 0 for q in rag_audit["queries"])
    assert sum(q["match_count"] for q in rag_audit["queries"]) == rag_audit["match_count"] == len(rag_audit["references"])
    assert budget["dropped_rag_chunks_for_budget"] == 4 - rag_audit["match_count"]


def test_end_to_end_max_chars_truncation_syncs_mitre_grounding_and_non_negative_dropped_groups(monkeypatch, tmp_path):
    # Case 1: 6 groups where only 1 group fits in max_chars; tail group #6 carries T1005.
    hits = []
    for i in range(5):
        h = _hit("550", 12 - i, log=f"Alert {i} " + ("a" * 800), path=f"/var/opt/app{i}/f{i}.txt", ts=f"2026-12-01T12:50:0{i}Z")
        hits.append(h)
    tail = _hit("550", 5, log="Sensitive read " + ("b" * 200), path="/var/opt/tail/secret.txt", ts="2026-12-01T12:50:09Z")
    tail["_source"]["rule"]["mitre"] = {"id": ["T1005"]}
    hits.append(tail)
    agg = analysis_service.aggregate_alerts(hits)

    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *_: 16384)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_window_chat", lambda *_a, **_k: {
        "model": "qwen2.5:7b",
        "done_reason": "stop",
        "prompt_eval_count": 300,
        "eval_count": 50,
        "message": {"content": _valid_window_json(mitre=["T1005"])},
    })
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 16384})

    svc = analysis_service.AnalysisService({
        "ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
        "extractor": {"fields": []},
        "rag": {"enabled": False, "data_dir": str(tmp_path)},
        "dashboard": {"max_groups_in_prompt": 6, "max_window_prompt_chars": 1750, "min_output_tokens": 512},
        "playbooks": {"enabled": False},
    })
    out = svc.analyze_aggregate(agg, "qwen2.5:7b", language="en")
    assert out["coverage"]["included_groups"] == 1
    assert out["provenance"]["mitre_grounding"]["T1005"] == "unconfirmed_inference"

    # Case 2: 8 long FIM groups (1200 digits) + 2 short dpkg groups under tight max_chars + fit_prompt
    digit_hits = [
        _hit("550", 7, log=("9" * 1200), path=f"/var/cache/pkg{i}/big{i}.bin", ts=f"2026-12-01T12:50:0{i}Z")
        for i in range(8)
    ]
    digit_hits.append(_hit("2902", 3, log="dpkg install pkg", ts="2026-12-01T12:50:10Z"))
    digit_hits.append(_hit("2904", 3, log="dpkg half pkg", ts="2026-12-01T12:50:11Z"))
    digit_agg = analysis_service.aggregate_alerts(digit_hits)

    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 5500})
    svc2 = analysis_service.AnalysisService({
        "ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
        "extractor": {"fields": []},
        "rag": {"enabled": False, "data_dir": str(tmp_path)},
        "dashboard": {"max_groups_in_prompt": 10, "max_window_prompt_chars": 3800, "min_output_tokens": 2048},
        "playbooks": {"enabled": False},
    })
    out2 = svc2.analyze_aggregate(digit_agg, "qwen2.5:7b", language="en")
    b2 = out2["provenance"]["context_budget"]
    assert b2["dropped_groups_for_budget"] >= 0
    if "output_fit_detail" in b2:
        assert b2["output_fit_detail"]["dropped_groups"] >= 0


def test_collapse_fim_dir_bursts_blocks_bypass_paths_missing_ts_diff_and_empty_agent():
    # Unnormalized sensitive paths must never collapse into 1 directory summary
    bypass_paths = [
        [f"//etc/sudoers.d/a{i}" for i in range(4)],
        [f"/var/../etc/cron.d/a{i}" for i in range(4)],
        [f"/./etc/passwd{i}" for i in range(4)],
        [f"/usr//bin/sh{i}" for i in range(4)],
        [f"/home/alice/.ssh/k{i}" for i in range(4)],
        [f"/var/spool/cron/crontabs/u{i}" for i in range(4)],
    ]
    for paths in bypass_paths:
        agg = analysis_service.aggregate_alerts([
            _hit("550", 7, log=f"mod {p}", path=p, ts=f"2026-12-01T12:50:0{i}Z")
            for i, p in enumerate(paths)
        ])
        prompt, cov = analysis_service.format_window_for_llm(agg, max_groups=10, collapse_fim_dirs=True)
        assert "collapsed 4 FIM groups" not in prompt, paths
        assert cov["included_groups"] == 4

    # Missing or unparseable timestamps must not collapse
    no_ts_agg = analysis_service.aggregate_alerts([
        _hit("550", 5, log=f"mod {i}", path=f"/usr/share/doc/pkg/f{i}.txt", ts="")
        for i in range(4)
    ])
    prompt_no_ts, _ = analysis_service.format_window_for_llm(no_ts_agg, max_groups=10, collapse_fim_dirs=True)
    assert "collapsed 4 FIM groups" not in prompt_no_ts

    # Missing agent / agent_id must not collapse together
    no_agent_hits = []
    for i in range(4):
        h = _hit("550", 5, log=f"mod {i}", agent="", path=f"/usr/share/doc/pkg/f{i}.txt", ts=f"2026-12-01T12:50:0{i}Z")
        h["_source"]["agent"] = {}
        no_agent_hits.append(h)
    no_agent_agg = analysis_service.aggregate_alerts(no_agent_hits)
    prompt_no_agent, _ = analysis_service.format_window_for_llm(no_agent_agg, max_groups=10, collapse_fim_dirs=True)
    assert "collapsed 4 FIM groups" not in prompt_no_agent

    # Group with syscheck.diff on the 2nd sample (playbook_samples) must not collapse
    diff_hits = [
        _hit("550", 5, log="mod a", path="/usr/share/doc/pkg/f0.txt", ts="2026-12-01T12:50:00Z"),
        _hit("550", 5, log="mod diff", syscheck={"path": "/usr/share/doc/pkg/f0.txt", "diff": "+NOPASSWD"}, ts="2026-12-01T12:50:01Z"),
        *[_hit("550", 5, log=f"mod {i}", path=f"/usr/share/doc/pkg/f{i}.txt", ts=f"2026-12-01T12:50:0{i}Z") for i in range(1, 5)],
    ]
    diff_agg = analysis_service.aggregate_alerts(diff_hits)
    prompt_diff, _ = analysis_service.format_window_for_llm(diff_agg, max_groups=10, collapse_fim_dirs=True)
    assert "/usr/share/doc/pkg/f0.txt" in prompt_diff


def test_select_prompt_groups_agent_strict_no_orphan_and_protects_high_priority():
    # Empty agent on 2902 must NOT match victim-02 FIM when other groups carry agents
    empty_dpkg = _hit("2902", 3, log="dpkg empty agent", agent="", ts="2026-12-01T12:50:02Z")
    empty_dpkg["_source"]["agent"] = {}
    mixed = analysis_service.aggregate_alerts([
        _hit("550", 9, log="fim 1", agent="victim-02", path="/opt/a1", ts="2026-12-01T12:50:00Z"),
        _hit("550", 8, log="fim 2", agent="victim-02", path="/opt/a2", ts="2026-12-01T12:50:01Z"),
        empty_dpkg,
    ])
    p_mixed, _ = analysis_service.format_window_for_llm(mixed, max_groups=2)
    assert "rule=2902;" not in p_mixed

    # max_groups=2 and max_groups=3 must not evict high-severity/protected 5402 for low-level dpkg 2902/2904
    high_agg = analysis_service.aggregate_alerts([
        _hit("550", 7, log="fim top", path="/opt/top", ts="2026-12-01T12:50:00Z"),
        _hit("5402", 10, log="sudo: alice : USER=root ; COMMAND=/bin/id", ts="2026-12-01T12:50:01Z"),
        _hit("550", 7, log="fim other", path="/opt/other", ts="2026-12-01T12:50:02Z"),
        _hit("2902", 3, log="dpkg inst", ts="2026-12-01T12:50:03Z"),
        _hit("2904", 3, log="dpkg conf", ts="2026-12-01T12:50:04Z"),
    ])
    p2, _ = analysis_service.format_window_for_llm(high_agg, max_groups=2)
    assert "rule=5402;" in p2 and "rule=2902;" not in p2

    p3, _ = analysis_service.format_window_for_llm(high_agg, max_groups=3)
    assert "rule=5402;" in p3 and "rule=2902;" in p3 and "rule=2904;" not in p3

    # Dropped 5402 on agent-B must NOT leave orphan 5501 on agent-B
    orphan_agg = analysis_service.aggregate_alerts([
        _hit("550", 9, log="fim A", agent="agent-A", path="/opt/a", ts="2026-12-01T12:50:00Z"),
        _hit("5402", 8, log="sudo B", agent="agent-B", ts="2026-12-01T12:50:01Z"),
        _hit("5501", 3, log="pam B", agent="agent-B", ts="2026-12-01T12:50:02Z"),
    ])
    p_orphan, _ = analysis_service.format_window_for_llm(orphan_agg, max_groups=2)
    assert "rule=5402;" in p_orphan and "rule=5501;" not in p_orphan


def test_retry_est_cap_handles_high_fixed_overhead_and_sets_retry_reason(monkeypatch):
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *_: 16384)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *_: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *_: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **_: SimpleNamespace())

    calls = []

    def chat(_base_url, _timeout, **req):
        calls.append(len(req["messages"][1]["content"]))
        if len(calls) == 1:
            return {"done_reason": "context_length"}
        return {
            "model": "qwen2.5:7b",
            "done_reason": "stop",
            "prompt_eval_count": 1000,
            "eval_count": 50,
            "message": {"content": _valid_window_json()},
        }

    monkeypatch.setattr(llm, "_ollama_window_chat", chat)
    big_text = "group-line " * 120
    small_text = "group-line " * 20
    res, prov = llm.analyze_window(
        big_text,
        language="en",
        include_provenance=True,
        fit_prompt=lambda fits: small_text if fits(small_text) else None,
        min_output_tokens=512,
    )
    assert res["severity"] == "medium"
    assert len(calls) == 2 and calls[1] < calls[0]
    assert prov["context_budget"]["context_length_retry"] == "retried"
    assert prov["context_budget"]["output_fit_reason"] == "context_length_retry"


def test_strip_fim_single_hash_and_mitre_dedupe_and_dense_json_cloud_backstop():
    added_log = "File '/opt/app/new.py' added md5sum is: '10e4adc653a9705e3fb55918972a1808' sha256sum is: '74264546a4c5bcbf420a6434a038d106976ddc33b34a86b20640881076525cd2'"
    stripped = analysis_service.strip_fim_hashes_for_prompt(added_log)
    assert "[hashes_omitted=true]" in stripped and "[hash_changed=true]" not in stripped
    assert "10e4adc653a9705e3fb55918972a1808" not in stripped

    agg = analysis_service.aggregate_alerts([
        _hit("550", 7, log="File '/var/tmp/x' modified", path="/var/tmp/x"),
    ])
    gkey = agg["groups"][0]["group_key"]
    prompt, _ = analysis_service.format_window_for_llm(
        agg,
        mitre_labels={gkey: "T1565.001, T1565.001?, T1070.004"},
    )
    assert "mitre=T1070.004,T1565.001;" in prompt
    assert "T1565.001?" not in prompt

    # Dense JSON where observed BPE tokens exceed estimate triggers fail-closed input_over_budget
    dense_json = json.dumps([{"a": "!", "b": "?"} for _ in range(120)])
    res, prov = analyze_cloud_window(
        "Analyze concisely.",
        dense_json,
        model="cloud-bpe-mock",
        max_context_tokens=4096,
        max_output_tokens=1024,
        transport=lambda _req: iter([{"choices": [{"delta": {}, "finish_reason": "context_length"}]}]),
        enabled=True,
    )
    assert res["severity"] == "unknown"
    assert prov["context_budget"]["status"] == "input_over_budget"
    assert prov["partial"] is True
