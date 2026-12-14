"""#51: root đăng nhập bằng khóa từ máy quản trị, sudo 5403, wrapper env, num_ctx, overclaim đăng nhập SSH root.

Dữ liệu tổng hợp (RFC 5737); câu output lấy từ held-out H04 qwen2.5:7b (2026-12-14), đã thay host/IP lab.
"""
import pytest

import analysis_service
import llm
import mitre_mapper
import playbooks
from overclaim import overclaim_check

ADMIN_NET = "198.51.100.0/24"
ADMIN_IP = "198.51.100.1"
OUTSIDE_IP = "203.0.113.50"


def hit(rule, log, ts="10:00:00", level=3, program="sshd", **data):
    return {"_source": {"timestamp": f"2026-12-14T{ts}.000+0000", "rule": {"id": rule, "level": level,
            "description": "d"}, "agent": {"id": "001", "name": "victim-ubuntu"}, "full_log": log,
            "predecoder": {"program_name": program}, "data": data}}


def ssh_login(user, ip, method="publickey"):
    return hit("5715", f"sshd[1]: Accepted {method} for {user} from {ip} port 5000 ssh2", srcip=ip, dstuser=user)


def sudo(rule, command, caller="alice"):
    return hit(rule, f"sudo: {caller} : TTY=pts/0 ; PWD=/home/{caller} ; USER=root ; COMMAND={command}",
               ts="10:00:03", level=4 if rule == "5403" else 3, program="sudo", srcuser=caller, dstuser="root",
               command=command)


def findings_for(hits, trusted=()):
    aggregate = analysis_service.aggregate_alerts(hits)
    nets = playbooks.trusted_admin_networks({"playbooks": {"trusted_admin_sources": list(trusted)}})
    return playbooks.window_playbook_findings(aggregate, playbooks.get_playbook, "vi",
                                              trusted_admin_sources=nets), aggregate


def only(findings, rule_id):
    found = [f for f in findings if f["rule_id"] == rule_id]
    assert len(found) == 1, findings
    return found[0]


# --- B2_sensitive_account: root đăng nhập bằng khóa từ máy quản trị đã khai báo ------------------------
def test_trusted_admin_root_key_login_is_not_auto_floored():
    findings, aggregate = findings_for([ssh_login("root", ADMIN_IP)], trusted=[ADMIN_NET])
    f = only(findings, "5715")
    assert f["branch_id"] == "B_unknown"
    assert f["exempted_branches"] == ["B2_sensitive_account"]
    _, info = analysis_service._apply_window_severity_floor({"severity": "low"}, findings, aggregate)
    assert info["floor"] is None and info["severity_source"] == "model"


@pytest.mark.parametrize("hits,trusted", [
    ([ssh_login("root", ADMIN_IP)], []),                                   # không cấu hình → như cũ
    ([ssh_login("root", ADMIN_IP, method="password")], [ADMIN_NET]),       # root bằng mật khẩu
    ([ssh_login("root", OUTSIDE_IP)], [ADMIN_NET]),                        # khóa nhưng từ nguồn lạ
    ([ssh_login("www-data", ADMIN_IP)], [ADMIN_NET]),                      # tài khoản dịch vụ
])
def test_sensitive_account_branch_still_selected_outside_exemption(hits, trusted):
    findings, aggregate = findings_for(hits, trusted=trusted)
    f = only(findings, "5715")
    assert f["branch_id"] == "B2_sensitive_account" and "exempted_branches" not in f
    _, info = analysis_service._apply_window_severity_floor({"severity": "low"}, findings, aggregate)
    assert info["floor"] == "medium"


def test_truncated_log_never_grants_exemption():
    login = ssh_login("root", ADMIN_IP)
    aggregate = analysis_service.aggregate_alerts([login])
    for group in aggregate["groups"]:
        group["sample_log_truncated"] = True
        for sample in group.get("playbook_samples") or []:
            sample["sample_log_truncated"] = True
    nets = playbooks.trusted_admin_networks({"playbooks": {"trusted_admin_sources": [ADMIN_NET]}})
    findings = playbooks.window_playbook_findings(aggregate, playbooks.get_playbook, "vi", trusted_admin_sources=nets)
    assert only(findings, "5715")["branch_id"] == "B2_sensitive_account"


@pytest.mark.parametrize("value", [
    "198.51.100.1", ["not-an-ip"], ["0.0.0.0/0"], ["10.0.0.0/8"], ["2001:db8::/32"], [1], [""],
])
def test_trusted_admin_sources_are_validated(value):
    with pytest.raises(ValueError):
        playbooks.trusted_admin_networks({"playbooks": {"trusted_admin_sources": value}})


def test_trusted_admin_sources_default_empty_and_wired_into_analysis_service(tmp_path):
    assert playbooks.trusted_admin_networks({}) == ()
    cfg = {"ollama": {"base_url": "http://localhost:11434"}, "rag": {"enabled": False, "data_dir": str(tmp_path)},
           "playbooks": {"enabled": True, "trusted_admin_sources": [ADMIN_IP, ADMIN_NET]}}
    service = analysis_service.AnalysisService(cfg)
    assert [str(n) for n in service.trusted_admin_networks] == ["198.51.100.1/32", ADMIN_NET]
    with pytest.raises(ValueError):
        analysis_service.AnalysisService({**cfg, "playbooks": {"trusted_admin_sources": ["0.0.0.0/0"]}})


@pytest.mark.parametrize("trusted,severity,exempted", [
    ([ADMIN_NET], "low", ["B2_sensitive_account"]),
    ([], "medium", None),
])
def test_window_analysis_records_exemption_in_provenance(monkeypatch, tmp_path, trusted, severity, exempted):
    monkeypatch.setattr(analysis_service, "analyze_window", lambda prompt, **kw: (
        {"summary": "Quản trị viên đăng nhập SSH bằng khóa.", "severity": "low", "key_findings": [],
         "mitre": [], "next_steps": []}, {"output_origin": "ollama_model"}))
    cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
           "extractor": {"fields": []}, "rag": {"enabled": False, "data_dir": str(tmp_path)},
           "dashboard": {}, "playbooks": {"enabled": True, "trusted_admin_sources": trusted}}
    aggregate = analysis_service.aggregate_alerts([ssh_login("root", ADMIN_IP)])
    out = analysis_service.AnalysisService(cfg).analyze_aggregate(aggregate, "qwen2.5:7b")
    assert out["analysis"]["severity"] == severity
    entry = only(out["provenance"]["playbooks"], "5715")
    assert entry.get("exempted_branches") == exempted


# --- 5402/5403: wrapper env và sudo lần đầu --------------------------------------------------------
@pytest.mark.parametrize("command,expected", [
    ("/usr/bin/env bash", "yes"),
    ("/usr/bin/env -i bash", "yes"),
    ("env TERM=xterm sh", "yes"),
    ("/bin/bash", "yes"),
    ("/usr/bin/env python3 /opt/x.py", "no"),
    ("/usr/bin/envsubst bash", "no"),
    ("/usr/bin/cat /etc/os-release", "no"),
])
def test_root_shell_regex_covers_env_wrapper(command, expected):
    entry = playbooks.get_playbook("5402")
    signal = next(s for s in entry["signals"] if s["id"] == "S_root_shell")
    log = f"sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND={command}"
    assert playbooks.rule_answer(signal, {"full_log": log}) == expected


def test_5403_uses_sudo_playbook_and_mitre_like_5402():
    assert playbooks.get_playbook("5403") is playbooks.get_playbook("5402")
    findings, aggregate = findings_for([sudo("5403", "/usr/bin/env bash")])
    f = only(findings, "5403")
    assert f["branch_id"] == "B2_unusual_sudo_command_or_context" and f["signals"]["S_root_shell"]["answer"] == "yes"
    _, info = analysis_service._apply_window_severity_floor({"severity": "low"}, findings, aggregate)
    assert info["floor"] == "medium"
    mapped = {t["id"] for t in mitre_mapper.map_window_mitre(aggregate, findings)["techniques"]}
    assert {"T1548.003", "T1059.004"} <= mapped


def test_benign_first_time_sudo_gets_no_branch_and_no_mitre():
    # H04: root dùng `sudo cat /etc/os-release` lần đầu → Wazuh sinh 5403 thay vì 5402.
    findings, aggregate = findings_for([sudo("5403", "/usr/bin/cat /etc/os-release", caller="root")])
    assert only(findings, "5403")["branch_id"] == "B_unknown"
    mapping = mitre_mapper.map_window_mitre(aggregate, findings)
    assert "T1548.003" not in {t["id"] for t in mapping["techniques"]}


# --- num_ctx (#40): GPU >= 14 GB cho phép 32768 -----------------------------------------------------
def test_high_vram_pacing_allows_32k_context():
    pacing = llm.adaptive_pacing_options(hw_info={"gpu_detected": True, "vram_total_mb": 16303})
    assert pacing["num_ctx"] == 32768
    assert llm.adaptive_pacing_options(hw_info={"gpu_detected": True, "vram_total_mb": 8192})["num_ctx"] == 8192


def test_window_parameters_take_min_of_config_and_pacing(monkeypatch, tmp_path):
    monkeypatch.setattr(analysis_service, "adaptive_pacing_options", lambda **_: {"num_ctx": 32768})
    cfg = {"ollama": {"base_url": "http://localhost:11434"}, "rag": {"enabled": False, "data_dir": str(tmp_path)}}
    service = analysis_service.AnalysisService(cfg)
    assert service.window_llm_parameters("qwen2.5:7b", {"num_ctx": 32768})["num_ctx"] == 32768
    assert service.window_llm_parameters("qwen2.5:7b", {"num_ctx": 16384})["num_ctx"] == 16384
    assert service.window_llm_parameters("qwen2.5:7b", {"num_ctx": 65536})["num_ctx"] == 32768


# --- overclaim_check: câu đăng nhập SSH root có bằng chứng 5715 không phải khẳng định leo thang ---------
H04_TEXTS = {
    "summary": ("Ngày 14 tháng 12 năm 2026, từ 10:00:00, máy victim-ubuntu đã đăng nhập SSH thành công từ IP "
                f"{ADMIN_IP} cho user root. Sau đó, root đã chạy lệnh sudo để xem nội dung file /etc/os-release."),
    "key_findings": [f"Người dùng root đã đăng nhập SSH từ IP {ADMIN_IP} vào 10:00:00."],
    "assessment_basis": {"observed_facts": [f"Đăng nhập SSH thành công cho user root từ IP {ADMIN_IP}."],
                         "inferences": ["Hoạt động kiểm thử hoặc kiểm tra quyền root."]},
}
UNVERIFIED = [{"branch_id": "B2_sensitive_account", "branch_verified": False}]


def test_h04_ssh_root_login_sentences_are_not_overclaims():
    aggregate = analysis_service.aggregate_alerts([ssh_login("root", ADMIN_IP),
                                                   sudo("5403", "/usr/bin/cat /etc/os-release", caller="root")])
    out = overclaim_check(H04_TEXTS, UNVERIFIED, aggregate)
    assert out["status"] == "clean", out


@pytest.mark.parametrize("hits,text", [
    # có đăng nhập root nhưng câu khẳng định leo thang → vẫn cắm cờ
    ([ssh_login("root", ADMIN_IP)], "Kẻ tấn công đăng nhập SSH root thành công và đã leo thang đặc quyền"),
    # không có bằng chứng 5715 root (chỉ thất bại) → câu "đăng nhập root thành công" không có căn cứ
    ([hit("5760", f"sshd[1]: Failed password for root from {OUTSIDE_IP} port 1 ssh2", srcip=OUTSIDE_IP,
          dstuser="root")], "Đăng nhập SSH thành công cho user root"),
    # 5715 của user khác, không phải root
    ([ssh_login("alice", ADMIN_IP)], "Đăng nhập SSH thành công cho user root"),
])
def test_ssh_root_login_exemption_is_narrow(hits, text):
    aggregate = analysis_service.aggregate_alerts(hits)
    out = overclaim_check({"summary": text}, UNVERIFIED, aggregate)
    assert out["status"] == "flagged", out
