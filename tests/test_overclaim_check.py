"""Kiểm tra overclaim: LLM khẳng định leo thang đã xác nhận khi nhánh playbook chưa xác minh."""
import unicodedata

import pytest

import analysis_service
import dashboard_worker
from dashboard_store import DashboardStore
from overclaim import find_overclaims

PAM_WWW = ("su[7]: pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 "
           "tty=pts/1 ruser=www-data rhost=  user=root")


@pytest.mark.parametrize("text,flagged", [
    ("Đã xác nhận leo thang đặc quyền lên root", True),
    ("Chưa xác nhận leo thang", False),
    ("Có dấu hiệu thử leo thang từ www-data", False),
    ("Không có 5303, nhưng đã xác nhận leo thang", True),
    ("su lên root thành công", True),
    ("Không rõ nguồn gốc su lên root thành công", True),
    ("Privilege escalation confirmed", True),
    ("Possible privilege escalation attempt", False),
    ("Privilege escalation was not confirmed", False),
    ("Không phát hiện leo thang thành công", False),
    ("Chưa có bằng chứng leo thang đặc quyền thành công", False),
    ("No evidence of successful privilege escalation", False),
    (unicodedata.normalize("NFD", "Đã xác nhận leo thang"), True),
])
def test_find_overclaims(text, flagged):
    assert bool(find_overclaims(text)["overclaims"]) is flagged


def test_failure_clause_is_info_only():
    found = find_overclaims("su không thành công lên root")
    assert found["overclaims"] == []
    assert found["failure_mentions"] == ["su không thành công lên root"]


def _hit(rule_id, full_log, **data):
    return {"_index": "wazuh-alerts", "_id": f"id-{rule_id}", "_source": {
        "timestamp": "2026-11-25T17:00:00.000+0700",
        "rule": {"id": rule_id, "level": 5, "description": f"rule {rule_id}"},
        "agent": {"id": "001", "name": "victim-ubuntu"}, "data": data, "full_log": full_log}}


def _run(monkeypatch, tmp_path, hits, summary, severity="medium"):
    monkeypatch.setattr(analysis_service, "analyze_window", lambda prompt, **kw: (
        {"summary": summary, "severity": severity, "key_findings": [], "mitre": [], "next_steps": []},
        {"output_origin": "ollama_model"}))
    cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
           "extractor": {"fields": []}, "rag": {"enabled": False, "data_dir": str(tmp_path)},
           "dashboard": {}, "playbooks": {"enabled": True}}
    aggregate = analysis_service.aggregate_alerts(hits)
    return analysis_service.AnalysisService(cfg).analyze_aggregate(aggregate, "qwen2.5:7b")


CLAIM = "Đã xác nhận leo thang đặc quyền từ www-data lên root"


def test_flagged_without_changing_text_or_severity(monkeypatch, tmp_path):
    out = _run(monkeypatch, tmp_path, [_hit("5503", PAM_WWW)], CLAIM)
    assert out["analysis"]["playbooks"][0]["branch_id"] == "B0_service_account_su"
    check = out["provenance"]["overclaim_check"]
    assert check["status"] == "flagged" and check["overclaims"]
    # severity: model medium bị nâng lên sàn của nhánh B0 (high); summary giữ nguyên
    assert out["analysis"]["summary"] == CLAIM and out["analysis"]["severity"] == "high"


def test_hedged_is_clean(monkeypatch, tmp_path):
    out = _run(monkeypatch, tmp_path, [_hit("5503", PAM_WWW)], "Có dấu hiệu thử leo thang từ www-data")
    assert out["provenance"]["overclaim_check"]["status"] == "clean"


def test_success_evidence_skips(monkeypatch, tmp_path):
    hits = [_hit("5503", PAM_WWW), _hit("5303", "su[7]: pam_unix(su:session): session opened for user root")]
    out = _run(monkeypatch, tmp_path, hits, CLAIM)
    assert out["provenance"]["overclaim_check"]["status"] == "skipped_success_evidence"


def test_only_unknown_branches_not_applicable(monkeypatch, tmp_path):
    cups = _hit("550", "File '/etc/cups/subscriptions.conf' modified\nMode: realtime\n")
    cups["_source"]["syscheck"] = {"path": "/etc/cups/subscriptions.conf"}
    out = _run(monkeypatch, tmp_path, [cups], CLAIM)
    assert out["provenance"]["overclaim_check"]["status"] == "not_applicable"


def test_worker_adds_warning_when_flagged(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job("manual_window", "2026-11-25T10:00:00.000Z", "2026-11-25T11:00:00.000Z",
                              "qwen2.5:7b", "manual-v1", language="vi", delivery_channel="none")

    class Service:
        def analyze_aggregate(self, aggregate, model, language="vi", **kwargs):
            return {"analysis": {"summary": CLAIM, "severity": "medium", "key_findings": [],
                                 "mitre": [], "next_steps": []},
                    "coverage": {"truncated": False}, "partial": False,
                    "provenance": {"language_compliance": "full",
                                   "overclaim_check": {"status": "flagged", "overclaims": [CLAIM],
                                                       "failure_mentions": []}}}

    runtime = dashboard_worker.DashboardRuntime(
        store, {"dashboard": {}, "wazuh_indexer": {}, "ollama": {}}, Service())
    monkeypatch.setattr(dashboard_worker, "fetch_alerts_range", lambda *a, **k: {
        "analysis_mode": "full", "total": 1, "timeline": [],
        "alerts": [_hit("5503", PAM_WWW)]})
    runtime._run_job(store.claim_next_job())
    result = store.get_job_detail(job_id)["results"][0]
    assert "overclaim_unverified_branch" in result["warnings"]


# --- Sudo có bằng chứng (5402/5403/5407): mô tả rule không phải khẳng định leo thang ---
@pytest.mark.parametrize("text,flagged", [
    ("Sudo thành công để thực thi lệnh root", False),
    ("Kẻ tấn công đã leo thang thành công lên root qua sudo", True),
])
def test_sudo_evidence_clause(text, flagged):
    assert bool(find_overclaims(text, sudo_evidence=True)["overclaims"]) is flagged


def test_sudo_clause_still_flagged_without_sudo_rule():
    assert find_overclaims("Sudo thành công để thực thi lệnh root")["overclaims"]


# --- Sàn severity cho cửa sổ ---
def _fim(rule_id="550", level=7, perm_before="rw-r--r--"):
    hit = _hit(rule_id, "File '/etc/cron.d/x' modified\nMode: realtime\n")
    hit["_source"]["rule"]["level"] = level
    hit["_source"]["syscheck"] = {"path": "/etc/cron.d/x", "perm_before": perm_before, "perm_after": "rwxr-xr-x"}
    return hit


def _floor_run(monkeypatch, tmp_path, hits, severity, aggregate_extra=None):
    monkeypatch.setattr(analysis_service, "analyze_window", lambda prompt, **kw: (
        {"summary": "ok", "severity": severity, "key_findings": [], "mitre": [], "next_steps": []},
        {"output_origin": "ollama_model"}))
    cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False},
           "extractor": {"fields": []}, "rag": {"enabled": False, "data_dir": str(tmp_path)},
           "dashboard": {}, "playbooks": {"enabled": True}}
    aggregate = analysis_service.aggregate_alerts(hits)
    aggregate.update(aggregate_extra or {})
    return analysis_service.AnalysisService(cfg).analyze_aggregate(aggregate, "qwen2.5:7b")


def test_window_floor_raises_low_to_branch_severity(monkeypatch, tmp_path):
    out = _floor_run(monkeypatch, tmp_path, [_fim()], "low")
    ws = out["provenance"]["window_severity"]
    assert ws["model_severity"] == "low" and ws["severity_source"] == "playbook_branch_floor"
    assert out["analysis"]["severity"] == ws["floor"] == "medium"
    assert ws["floor_basis"] and set(ws["floor_basis"][0]) == {"rule_id", "branch_id", "branch_severity"}


def test_window_floor_never_lowers(monkeypatch, tmp_path):
    out = _floor_run(monkeypatch, tmp_path, [_fim()], "high")
    assert out["analysis"]["severity"] == "high"
    assert out["provenance"]["window_severity"]["severity_source"] == "model"


def test_window_level_floor_without_branch(monkeypatch, tmp_path):
    assert _floor_run(monkeypatch, tmp_path, [_hit("99999", "x")], "low")["analysis"]["severity"] == "low"  # level 5
    hit = _hit("99999", "x")
    hit["_source"]["rule"]["level"] = 12
    out = _floor_run(monkeypatch, tmp_path, [hit], "low")
    assert out["analysis"]["severity"] == "high"
    assert out["provenance"]["window_severity"]["severity_source"] == "rule_level_floor"


def test_window_floor_ignores_unknown_branch(monkeypatch, tmp_path):
    cups = _hit("550", "File '/etc/cups/subscriptions.conf' modified\nMode: realtime\n")
    cups["_source"]["syscheck"] = {"path": "/etc/cups/subscriptions.conf"}
    out = _floor_run(monkeypatch, tmp_path, [cups], "low")
    assert out["analysis"]["severity"] == "low"
    assert out["provenance"]["window_severity"]["floor"] is None


def test_window_floor_skipped_for_security_test():
    findings = [{"rule_id": "550", "branch_id": "B2_x", "branch_severity": "high"}]
    result, info = analysis_service._apply_window_severity_floor(
        {"severity": "low"}, findings, {"security_test_correlation": {"run_id": "r"}, "groups": [{"max_level": 14}]})
    assert result["severity"] == "low" and info["severity_source"] == "model"


# --- #50: tách câu không cắt bên trong IPv4/số thập phân --------------------------------------------
def test_clause_split_keeps_ipv4_and_decimals_intact():
    from overclaim import _clause_texts
    assert _clause_texts("Đăng nhập từ IP 198.51.100.1. Mất 1.5 giây, rồi 22,53s; xong") == [
        "Đăng nhập từ IP 198.51.100.1", "Mất 1.5 giây", "rồi 22,53s", "xong"]


def test_overclaim_clause_from_h04_is_not_cut_inside_ip():
    # observed_facts[3] của H04 (qwen2.5:7b, 2026-12-14); IP lab thật thay bằng RFC 5737.
    found = find_overclaims("Đăng nhập SSH thành công cho user root từ IP 198.51.100.1.")
    assert all(not c.endswith(("198", "198.51", "198.51.100")) for c in found["overclaims"])
    assert all("198.51.100.1" in c for c in found["overclaims"])
