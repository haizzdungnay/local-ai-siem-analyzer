"""Gán nhãn MITRE bằng code (mitre_mapper): luật A-D, replay lab job #292, tích hợp analyze_aggregate."""
import json
from pathlib import Path

import analysis_service
import mitre_mapper as mm

CATALOG = set(json.loads((Path(mm.__file__).parent / "enterprise_mitre_ids.json").read_text()))


def g(rule, key=None, count=1, path="", ip="", mitre=(), first="2026-12-02T10:00:00.000+0700",
      last=None, **extra):
    return {"group_key": key or f"g{rule}{path}{ip}", "rule_id": rule, "count": count, "syscheck_path": path,
            "source_ip": ip, "agent": "victim-ubuntu", "mitre": list(mitre), "mitre_sets": [list(mitre)],
            "first_seen": first, "last_seen": last or first, "description": "", "sample_log": "", "max_level": 5, **extra}


def run(*groups, findings=None):
    return mm.map_window_mitre({"groups": list(groups)}, findings)


def ids(result, tier=None):
    return {t["id"] for t in result["techniques"] if tier in (None, t["tier"])}


def test_fixture_292_replay():
    path = "/etc/cron.d/labtest-mitre"
    t0, t1, t2 = "2026-12-02T10:00:00.000+0700", "2026-12-02T10:01:00.000+0700", "2026-12-02T10:03:00.000+0700"
    groups = [
        g("554", path=path, first=t0),
        g("550", path=path, mitre=["T1565.001"], first=t1),
        g("553", path=path, mitre=["T1070.004", "T1485"], first=t2),
        g("5501", count=4, mitre=["T1078"]),
        g("5402", count=4, mitre=["T1548.003"]),
        g("5502", count=4),
    ]
    finding = {"rule_id": "5402", "group_key": groups[4]["group_key"], "branch_id": "B2_unusual_sudo_command_or_context",
               "branch_severity": "medium", "signals": {"S_root_shell": {"answer": "yes"}}}
    result = run(*groups, findings=[finding])
    tiers = {t["id"]: t["tier"] for t in result["techniques"]}
    assert tiers == {"T1053.003": "evidence", "T1070.004": "evidence",
                     "T1548.003": "hypothesis", "T1059.004": "evidence"}
    sup = {(s["id"], s["reason"]) for s in result["suppressed"]}
    assert {("T1485", "single_deletion_no_context"), ("T1078", "pam_session_not_login"),
            ("T1565.001", "generic_fim_change")} <= sup
    assert "T1485" not in ids(result)
    assert [t["tier"] for t in result["techniques"]][0] == "evidence"
    assert set(tiers) <= CATALOG
    assert {"550", "554"} <= set(next(t for t in result["techniques"] if t["id"] == "T1053.003")["rule_ids"])


def test_fim_paths_positive_and_negative():
    cases = {
        "/etc/cron.d/x": "T1053.003", "/etc/crontab": "T1053.003", "/var/spool/cron/root": "T1053.003",
        "/etc/systemd/system/a.timer": "T1053.006", "/etc/systemd/system/a.service": "T1543.002",
        "/lib/systemd/system/a.service.d/o.conf": "T1543.002", "/etc/sudoers.d/x": "T1548.003",
        "/home/labuser/.ssh/authorized_keys": "T1098.004", "/etc/ld.so.preload": "T1574.006",
        "/etc/pam.d/sshd": "T1556.003", "/home/labuser/.bashrc": "T1546.004", "/etc/rc.local": "T1037.004",
        "/etc/passwd": "T1098", "/etc/group": "T1098.007", "/etc/cron.d/x.dpkg-new": "T1053.003",
    }
    for path, expected in cases.items():
        assert expected in ids(run(g("554", path=path))), path
    for path in ["/etc/cups/subscriptions.conf", "/etc/cron.daily", "/tmp/authorized_keys.bak", "/etc/sudoers.bak",
                 "/etc/systemd/system/a.txt"]:
        assert not run(g("554", path=path))["techniques"], path


def test_passwd_with_user_added_and_binary_package_update():
    assert "T1136.001" in ids(run(g("550", path="/etc/passwd"), g("5902")), "evidence")
    assert "T1136.001" not in ids(run(g("550", path="/etc/passwd")))
    assert ids(run(g("550", path="/usr/bin/ls"))) == {"T1554"}
    pkg = run(g("550", path="/usr/bin/ls", mitre=["T1565.001"]), g("2902"))
    assert not pkg["techniques"] and {"id": "T1554", "rule_id": "550", "reason": "package_update"} in pkg["suppressed"]
    assert not run(g("554", path="/usr/bin/ls"))["techniques"]


def test_suid_signal_and_perm():
    sig = {"rule_id": "550", "group_key": "k", "branch_severity": "high",
           "signals": {"S_suid_sgid_added": {"answer": "yes"}}}
    assert "T1548.001" in ids(run(g("550", key="k", path="/opt/x"), findings=[sig]), "evidence")
    assert "T1548.001" in ids(run(g("554", path="/opt/x", perm_after="rwsr-xr-x")))
    assert "T1548.001" in ids(run(g("550", path="/opt/x", perm_after="rwsr-xr-x", perm_before="rwxr-xr-x")))
    assert "T1548.001" not in ids(run(g("550", path="/opt/x", perm_after="rwsr-xr-x", perm_before="rwsr-xr-x")))
    assert "T1548.001" not in ids(run(g("554", path="/opt/x", perm_after="rwxr-xr-x")))


def test_deletion_rules():
    lone = run(g("553", path="/etc/cron.d/x", mitre=["T1070.004", "T1485"]))
    assert not lone["techniques"] and {s["id"] for s in lone["suppressed"]} == {"T1070.004", "T1485"}
    assert "T1070.002" in ids(run(g("553", path="/var/log/auth.log")), "evidence")
    # xóa trước khi tạo → không phải chuỗi tạo rồi xóa
    reverse = run(g("553", path="/tmp/a", first="2026-12-02T09:00:00.000+0700"), g("554", path="/tmp/a"))
    assert not reverse["techniques"]
    mass = [g("553", path=f"/tmp/d{i}", count=3) for i in range(20)]
    assert ids(run(*mass)) == {"T1485"} and run(*mass)["techniques"][0]["tier"] == "hypothesis"
    assert not run(*mass[:19])["techniques"]


def test_auth_failures_and_bruteforce_chain():
    assert run(g("5760", ip="203.0.113.9", count=4))["techniques"][0]["tier"] == "hypothesis"
    # Một lần thử sinh alert ở nhiều rule: 5760 ×5 + 5503 ×5 là 5 lần thử (không phải 10); ×3 + ×2 chỉ là 2.
    two = run(g("5760", ip="203.0.113.9", count=5), g("5503", ip="203.0.113.9", count=5))
    assert two["techniques"][0] == {**two["techniques"][0], "id": "T1110.001", "tier": "evidence"}
    few = run(g("5760", ip="203.0.113.9", count=3), g("5503", ip="203.0.113.9", count=3))
    assert few["techniques"][0]["tier"] == "hypothesis"
    other = run(g("5760", ip="203.0.113.9", count=3), g("5503", ip="203.0.113.8", count=3))
    assert other["techniques"][0]["tier"] == "hypothesis"
    assert "T1021.004" not in ids(run(g("5760", ip="203.0.113.9", count=9, mitre=["T1110.001", "T1021.004"])))
    spray = g("5710", ip="203.0.113.9", count=3, playbook_samples=[{"srcuser": u} for u in "abc"])
    assert "T1110.003" in ids(run(spray)) and "T1110.003" not in ids(run(g("5710", ip="203.0.113.9")))
    corr = run(g("5712", ip="203.0.113.9", mitre=["T1110"]))
    assert corr["techniques"][0]["id"] == "T1110" and corr["techniques"][0]["tier"] == "evidence"
    assert ids(run(g("5720", ip="203.0.113.9", mitre=["T1110.001"]))) == {"T1110.001"}
    ok = g("5715", ip="203.0.113.9", mitre=["T1078", "T1021"], first="2026-12-02T10:05:00.000+0700")
    attack = run(g("5760", ip="203.0.113.9", count=6), ok)
    tiers = {t["id"]: t["tier"] for t in attack["techniques"]}
    assert tiers["T1078"] == "hypothesis" and tiers["T1021.004"] == "evidence"
    alone = run(ok)
    assert not alone["techniques"] and {s["reason"] for s in alone["suppressed"]} == {"login_without_attack_context"}
    late = run(g("5760", ip="203.0.113.9", count=6, first="2026-12-02T10:09:00.000+0700"), ok)
    assert "T1078" not in ids(late)
    w = run(g("40112", ip="203.0.113.9", mitre=["T1078", "T1110"]))
    assert ids(w) == {"T1078", "T1110"}


def test_pam_sudo_and_misc_rules():
    pam = run(g("5501", mitre=["T1078"]), g("5502"))
    assert not pam["techniques"] and pam["suppressed"] == [{"id": "T1078", "rule_id": "5501", "reason": "pam_session_not_login"}]
    sudo = g("5402", key="s", mitre=["T1548.003"])
    low = [{"rule_id": "5402", "group_key": "s", "branch_id": "B3", "branch_severity": "low", "signals": {}}]
    for findings in (None, low):
        res = run(sudo, findings=findings)
        assert not res["techniques"] and res["suppressed"][0]["reason"] == "routine_sudo"
    med = [{"rule_id": "5402", "group_key": "s", "branch_id": "B1", "branch_severity": "high", "signals": {}}]
    assert ids(run(sudo, findings=med)) == {"T1548.003"}
    assert ids(run(g("5902"))) == {"T1136.001"} and not run(g("5901"))["techniques"]
    assert ids(run(g("2961")), "hypothesis") == {"T1098"}
    gone = run(g("100130", mitre=["T1531"]))
    assert not gone["techniques"] and gone["suppressed"][0]["reason"] == "admin_account_removal"
    assert ids(run(g("506")), "hypothesis") == {"T1562.001"}
    web = run(g("31151", mitre=["T1595.002"]))
    assert web["techniques"][0]["basis"] == "web_rule_static" and web["techniques"][0]["tier"] == "hypothesis"
    assert not run(g("23502"))["techniques"]
    unknown = run(g("9999", mitre=["T1190"]))
    assert not unknown["techniques"] and unknown["static_unmapped"] == [{"id": "T1190", "rule_id": "9999"}]


def test_554_without_path_and_alert_path():
    res = run(g("554", mitre=["T1565.001"]))
    assert not res["techniques"] and res["suppressed"][0]["reason"] == "no_path_field"
    alert = {"rule.id": "554", "syscheck.path": "/etc/cron.d/x", "timestamp": "2026-12-02T10:00:00.000+0700"}
    assert ids(mm.map_alert_mitre(alert)) == {"T1053.003"}
    sudo = {"rule": {"id": "5402", "mitre": {"id": ["T1548.003"]}}, "data": {"command": "/bin/bash"},
            "full_log": "sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"}
    assert {"T1548.003", "T1059.004"} <= ids(mm.map_alert_mitre(sudo))


def test_display_and_prompt_labels():
    res = run(g("554", key="k1", path="/etc/cron.d/x"), g("5402", key="k2"))
    assert mm.group_mitre_labels(res) == {"k1": "T1053.003"}
    lines = mm.format_mitre_details({"mitre_details": [
        {"id": "T1053.003", "tier": "evidence", "evidence": "/etc/cron.d/x"},
        {"id": "T1548.003", "tier": "hypothesis"}]}, "vi")
    assert lines == ["T1053.003 Cron [bằng chứng: /etc/cron.d/x]", "T1548.003 Sudo and Sudo Caching [giả thuyết]"]
    assert mm.format_mitre_details({"mitre_details": [{"id": "T1548.003", "tier": "hypothesis"}]}, "en")[0].endswith("[hypothesis]")
    assert mm.format_mitre_details({"mitre": ["T1"]}) == []


def test_analyze_aggregate_overrides_llm_mitre(monkeypatch):
    groups = [g("554", key="k1", path="/etc/cron.d/x"), g("553", key="k2", path="/etc/cron.d/x",
              mitre=["T1485"], first="2026-12-02T10:05:00.000+0700", sample_log="")]
    aggregate = {"analysis_mode": "full", "total_alerts": 2, "total_groups": 2, "unique_rules": 2, "unique_agents": 1,
                 "unique_source_ips": 0, "groups": groups, "alerts": [], "timeline": [], "source_truncated": False}
    cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
           "extractor": {"fields": []}, "rag": {"enabled": False}, "dashboard": {}}
    prompts = []
    llm = {"summary": "s", "severity": "medium", "key_findings": ["k"], "mitre": ["T1485"], "next_steps": [],
           "response_language": "en", "confidence": 70,
           "assessment_basis": {"observed_facts": [], "inferences": [], "uncertainties": [], "limitations": []}}
    monkeypatch.setattr(analysis_service, "analyze_window",
                        lambda prompt, **kw: (prompts.append(prompt) or llm, {"output_origin": "ollama_model"}))
    out = analysis_service.AnalysisService(cfg).analyze_aggregate(aggregate, "qwen2.5:7b", language="en")
    assert out["analysis"]["mitre"] == ["T1053.003", "T1070.004"]
    assert [d["tier"] for d in out["analysis"]["mitre_details"]] == ["evidence", "evidence"]
    assert out["provenance"]["mitre_model_raw"] == ["T1485"]
    assert out["provenance"]["mitre_mapping"]["version"] == mm.MITRE_MAPPING_VERSION
    assert out["provenance"]["mitre_grounding"] == {"T1485": "alert_annotation"}
    assert "mitre=T1485" not in prompts[0] and "mitre=T1053.003" in prompts[0]


def test_mitre_mapping_eval_script_runs(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mitre_mapping_eval", Path(__file__).resolve().parents[1] / "eval" / "mitre_mapping_eval.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.main(["--out-prefix", str(tmp_path / "out")])
    assert report["case_count"] == 33 and (tmp_path / "out.json").exists()
    assert "Bất đồng" in (tmp_path / "out.md").read_text(encoding="utf-8")
    assert report["totals"]["mapper"]["precision"] >= report["totals"]["static_wazuh"]["precision"]
