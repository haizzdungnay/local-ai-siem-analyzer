"""Sửa theo lab live 2026-12-07 (S2–S6): fixture synthetic (victim-ubuntu/labuser, IP 203.0.113.x)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))
import analysis_service
import mitre_mapper
import narrative_eval
import playbooks
import window_facts as wf
from auth_attempts import count_attempts


def hit(rule, log="", ts="10:00:00.000", level=5, desc="d", program="sshd", syscheck=None, **data):
    source = {"timestamp": f"2026-12-07T{ts}+0700", "rule": {"id": rule, "level": level, "description": desc},
              "agent": {"id": "001", "name": "victim-ubuntu"}, "full_log": log,
              "predecoder": {"program_name": program}, "data": data}
    if syscheck:
        source["syscheck"] = syscheck
    return {"_source": source}


def fim(rule, path, event, ts, changed=None, **extra):
    sc = {"path": path, "event": event, **extra}
    if changed is not None:
        sc["changed_attributes"] = changed
    return hit(rule, f"File '{path}' {event}", ts=ts, level=5 if rule != "550" else 7, program="syscheck", syscheck=sc)


def analyse(hits, language="vi"):
    aggregate = analysis_service.aggregate_alerts(hits)
    findings = playbooks.window_playbook_findings(aggregate, playbooks.get_playbook, language)
    mapping = mitre_mapper.map_window_mitre(aggregate, findings)
    return aggregate, findings, mapping, wf.build_window_facts(aggregate, findings, mapping, language)


def tech_ids(mapping):
    return {t["id"] for t in mapping["techniques"]}


# --- S3: shadow-utils sinh nhiều nhóm lock/backup -----------------------------------------
LOCKS = ("/etc/group.lock", "/etc/gshadow.lock", "/etc/passwd.lock", "/etc/shadow.lock", "/etc/subgid.lock")
BACKUPS = ("/etc/passwd-", "/etc/group-", "/etc/gshadow-", "/etc/shadow-", "/etc/subuid-", "/etc/subgid-",
           "/etc/subuid", "/etc/subgid")


def s3_hits():
    hits = []
    for i, cmd in enumerate(("/usr/sbin/useradd labvictim2", "/usr/sbin/usermod -aG sudo labvictim2",
                             "/usr/sbin/userdel labvictim2")):
        base = i * 20
        t = lambda sec: f"10:{(base + sec) // 60:02d}:{(base + sec) % 60:02d}.000"  # noqa: E731
        hits.append(hit("5402", f"sudo:  labuser : TTY=pts/0 ; PWD=/home/labuser ; USER=root ; COMMAND={cmd}",
                        ts=t(0), program="sudo", srcuser="labuser", dstuser="root", command=cmd))
        hits.append(hit("5501", "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by labuser(uid=1000)",
                        ts=t(0), program="sudo", desc="PAM: Login session opened."))
        for j, path in enumerate(LOCKS):
            hits.append(fim("554", path, "added", t(1 + j % 3)))
            hits.append(fim("553", path, "deleted", t(4 + j % 3)))
        for j, path in enumerate(BACKUPS):
            hits.append(fim("550", path, "modified", t(2 + j % 5), changed=["size", "mtime", "md5", "sha1", "sha256"]))
        hits.append(hit("5502", "sudo: pam_unix(sudo:session): session closed for user root", ts=t(9),
                        program="sudo", desc="PAM: Login session closed."))
    hits.append(hit("5902", "useradd[1]: new user: name=labvictim2, UID=1001", ts="10:00:03.000", program="useradd",
                    desc="New user added to the system."))
    hits.append(hit("5901", "groupadd[1]: new group: name=labvictim2, GID=1001", ts="10:00:03.500", program="groupadd",
                    desc="New group added to the system."))
    return hits


def test_s3_account_db_noise_collapsed_into_few_facts():
    aggregate, findings, mapping, bundle = analyse(s3_hits())
    assert aggregate["total_groups"] >= 20
    assert len(bundle["facts"]) <= 10, [f["text"] for f in bundle["facts"]]
    db = [f for f in bundle["facts"] if f["kind"] == "fim_account_db"]
    assert db and all("cập nhật CSDL tài khoản" in f["text"] for f in db)
    assert "passwd" in db[0]["text"] and "lần" in db[0]["text"] and "–" in db[0]["text"]
    assert not any(".lock" in f["text"] and f["kind"] != "fim_account_db" for f in bundle["facts"])
    en = analyse(s3_hits(), "en")[3]
    assert any("account database update" in f["text"] for f in en["facts"])


def test_s3_account_db_keeps_priority_star_and_single_fact_untouched():
    bundle = analyse([fim("550", "/etc/passwd", "modified", "10:00:00.000", changed=["md5", "sha256"])])[3]
    assert bundle["facts"][0]["kind"] == "fim_content"          # một fact đơn lẻ trên file chính: giữ nguyên
    lone_lock = analyse([fim("554", "/etc/passwd.lock", "added", "10:00:00.000")])[3]
    assert lone_lock["facts"][0]["kind"] == "fim_account_db"
    far = analyse([fim("550", "/etc/passwd-", "modified", "10:00:00.000"),
                   fim("550", "/etc/shadow-", "modified", "10:05:00.000")])[3]
    assert len(far["facts"]) == 2                               # cách >60s: không gộp


def test_s3_no_t1070_004_for_lock_files_and_reason_recorded():
    _, _, mapping, _ = analyse(s3_hits())
    assert "T1070.004" not in tech_ids(mapping)
    assert any(s["reason"] == "transient_lock_file" for s in mapping["suppressed"])
    real = mitre_mapper.map_window_mitre(analysis_service.aggregate_alerts([
        fim("554", "/etc/cron.d/x", "added", "10:00:00.000"), fim("553", "/etc/cron.d/x", "deleted", "10:01:00.000")]),
        None)
    assert "T1070.004" in tech_ids(real)                        # file thật vẫn tạo→xóa


def test_transient_suffixes_never_form_delete_chain():
    for suffix in (".lock", ".swp", "~", ".tmp", ".dpkg-new", "+", "-"):
        path = f"/tmp/work/file{suffix}"
        agg = analysis_service.aggregate_alerts([fim("554", path, "added", "10:00:00.000"),
                                                 fim("553", path, "deleted", "10:00:30.000")])
        assert "T1070.004" not in tech_ids(mitre_mapper.map_window_mitre(agg, None)), suffix
    assert mitre_mapper.is_transient_path("/etc/subgid.lock") and not mitre_mapper.is_transient_path("/etc/cron.d/x")


def test_s3_prompt_group_lines_compact_and_budget_shrinks_facts(monkeypatch, tmp_path):
    calls = []

    def stub(prompt, **kwargs):
        calls.append((prompt, kwargs))
        fit = kwargs["fit_prompt"]
        small = fit(lambda text: len(text) < 2500)           # ép ngân sách rất chặt
        calls.append(("fitted", small))
        return dict(narrative_eval.STUB_RESULT), {"output_origin": "ollama_model",
                                                  "context_budget": {"status": "within_estimate",
                                                                     "output_fit": "fitted", "min_output_target": 2048}}
    monkeypatch.setattr(analysis_service, "analyze_window", stub)
    cfg = {"ollama": {"base_url": "http://localhost:11434", "allow_remote": False}, "extractor": {"fields": []},
           "rag": {"enabled": False, "data_dir": str(tmp_path)}, "dashboard": {}, "playbooks": {"enabled": True}}
    out = analysis_service.AnalysisService(cfg).analyze_aggregate(
        analysis_service.aggregate_alerts(s3_hits()), "qwen2.5:7b")
    prompt, kwargs = calls[0]
    assert kwargs["min_output_tokens"] == 2048
    assert "account-database FIM event" in prompt and "File '/etc/passwd.lock' added" not in prompt
    assert "PAM session của sudo (không phải đăng nhập)" in prompt and "Login session" not in prompt
    fitted = calls[1][1]
    assert fitted is not None and "<CODE_FACTS>" in fitted
    detail = out["provenance"]["context_budget"]["output_fit_detail"]
    assert detail["reason"] == "reserve_output_tokens" and detail["target_output_count"] == 2048
    assert "groups" in detail["stages"]


def test_fit_prompt_facts_stage_keeps_star_and_sequences():
    aggregate, findings, mapping, bundle = analyse(s3_hits())
    starred = {f["id"] for f in bundle["facts"] if f["priority"]}
    in_seq = {f["id"] for f in bundle["facts"] if f["in_sequence"]}
    full = wf.format_facts_block(bundle)
    variants = list(wf.shrink_block_variants(bundle))
    assert variants
    block, dropped = variants[-1]
    assert len(block) < len(full) and "lược bớt khỏi prompt" in block
    assert not (set(dropped) & (starred | in_seq))
    assert all(f"{i} " in block for i in starred | in_seq)
    assert [f["id"] for f in bundle["facts"]] == [f"F{i}" for i in range(1, len(bundle["facts"]) + 1)]  # ID giữ nguyên


# --- llm.analyze_window: mục tiêu output ----------------------------------------------------
def test_analyze_window_fits_to_min_output_target(monkeypatch):
    import llm
    seen = []
    monkeypatch.setattr(llm, "_window_context_budget", lambda prompt, user, options, schema=None: {
        "num_predict": 947 if len(user) > 5000 else 3000, "requested_num_predict": 4096, "context_limit": 16384,
        "requested_output": 4096, "output_limit": 947 if len(user) > 5000 else 3000, "context_limit": 16384,
        "num_ctx": 16384, "estimated_prompt_count": 1, "estimated_message_count": 1, "estimator": "x"})
    monkeypatch.setattr(llm, "_ollama_model_context", lambda *a: 32768)
    monkeypatch.setattr(llm, "_ollama_truncation_guard", lambda *a: True)
    monkeypatch.setattr(llm, "_ollama_resident", lambda *a: True)
    monkeypatch.setattr(llm.ollama_sdk, "Client", lambda **k: object())

    def chat(base_url, timeout, **request):
        seen.append(request["options"]["num_predict"])
        return {"message": {"content": "{}"}, "done_reason": "stop", "prompt_eval_count": 10, "eval_count": 10}
    monkeypatch.setattr(llm, "_ollama_window_chat", chat)
    goals = []

    def fit(fits):
        goals.append(fits("x" * 100))
        return "x" * 100
    result = llm.analyze_window("y" * 6000, fit_prompt=fit, include_provenance=True)
    budget = result[1]["context_budget"]
    assert goals == [True] and seen == [3000]
    assert budget["min_output_target"] == 2048 and budget["output_fit"] == "fitted"
    # đã đủ chỗ → không gọi fit_prompt
    goals.clear()
    llm.analyze_window("y" * 100, fit_prompt=fit, include_provenance=True)
    assert goals == []


# --- S2: đếm lần thử --------------------------------------------------------------------------
def s2_hits():
    hits = []
    for i in range(6):
        sec = 10 * i
        ts = lambda ms: f"10:00:{sec:02d}.{ms:03d}"  # noqa: E731
        pid = 4000 + i
        hits.append(hit("5710", f"sshd[{pid}]: Invalid user labtest-nouser from 203.0.113.9 port {5000 + i}",
                        ts=ts(100), srcip="203.0.113.9"))
        if i < 5:
            hits.append(hit("5710", f"sshd[{pid}]: Failed password for invalid user labtest-nouser from 203.0.113.9 "
                                    f"port {5000 + i} ssh2", ts=ts(300), srcip="203.0.113.9"))
        hits.append(hit("5503", f"sshd[{pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
                                f"tty=ssh ruser= rhost=203.0.113.9", ts=ts(500), program="sshd"))
    hits.append(hit("5715", "sshd[4100]: Accepted password for labuser from 203.0.113.9 port 6000 ssh2",
                    ts="10:01:10.000", srcip="203.0.113.9", dstuser="labuser"))
    hits.append(hit("5501", "sshd[4100]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by (uid=0)",
                    ts="10:01:10.500", program="sshd", desc="PAM: Login session opened."))
    hits.append(hit("5502", "sshd[4100]: pam_unix(sshd:session): session closed for user labuser", ts="10:01:40.000",
                    program="sshd", desc="PAM: Login session closed."))
    return hits


def test_s2_attempts_not_alert_sum():
    aggregate, findings, mapping, bundle = analyse(s2_hits())
    fails = [f for f in bundle["facts"] if f["kind"] == "auth_fail"]
    assert len(fails) == 1                                     # một fact cho IP, không "12" + "6"
    fail = fails[0]
    assert fail["count"] == 6 and "≈6 lần thử" in fail["text"], fail["text"]
    assert "5710×11" in fail["text"] and "5503×6" in fail["text"] and "17 alert" in fail["text"]
    assert 'user "labtest-nouser"' in fail["text"] and 'user "?"' not in fail["text"] and "?" not in fail["entities"]["users"]
    assert any("6 lần thất bại" in s["text"] for s in bundle["sequences"])


def test_s2_unknown_user_wording_and_english():
    only_pam = analyse([hit("5503", "sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9",
                            ts=f"10:00:{i * 9:02d}.000", program="sshd") for i in range(3)])[3]
    assert "không rõ user" in only_pam["facts"][0]["text"] and 'user "?"' not in only_pam["facts"][0]["text"]
    en = analyse(s2_hits(), "en")[3]
    assert any("≈6 failed authentication attempts" in f["text"] for f in en["facts"])


def test_s2_mitre_threshold_uses_attempts_not_alerts():
    _, _, mapping, _ = analyse(s2_hits())
    brute = next(t for t in mapping["techniques"] if t["id"] == "T1110.001")
    assert brute["tier"] == "evidence" and "auth_failures=6" in brute["evidence"]
    few = [hit("5710", f"sshd[{i}]: Invalid user x from 203.0.113.9 port 1", ts=f"10:00:{i * 9:02d}.100",
               srcip="203.0.113.9") for i in range(4)]
    few += [hit("5503", f"sshd[{i}]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9",
                ts=f"10:00:{i * 9:02d}.300", program="sshd") for i in range(4)]
    _, _, mapping, _ = analyse(few)                              # 8 alert nhưng chỉ 4 lần thử (<5)
    assert next(t for t in mapping["techniques"] if t["id"] == "T1110.001")["tier"] == "hypothesis"


def test_count_attempts_burst_and_correlation_rules():
    burst = [(f"2026-12-07T10:00:00.{i:03d}+0700", "5760") for i in range(100)]
    burst += [(f"2026-12-07T10:00:00.{i:03d}+0700", "5503") for i in range(100)]
    assert count_attempts(burst)["attempts"] == 100            # tốc độ cao trong một cụm vẫn đếm đúng
    mixed = [("2026-12-07T10:00:00.000+0700", "5760"), ("2026-12-07T10:00:09.000+0700", "5760"),
             ("2026-12-07T10:00:10.000+0700", "5712")]
    assert count_attempts(mixed)["attempts"] == 2              # 5712 (tương quan) không làm min về 1


def test_s2_sshd_session_single_fact_open_then_close():
    bundle = analyse(s2_hits())[3]
    sess = [f for f in bundle["facts"] if f["kind"] == "pam_session_login"]
    assert len(sess) == 1
    text = sess[0]["text"]
    assert 'user "labuser"' in text and text.index("mở 10:01:10") < text.index("đóng 10:01:40")
    assert {"5501", "5502"} <= set(sess[0]["rule_ids"])
    en = analyse(s2_hits(), "en")[3]
    assert any("opened 10:01:10, closed 10:01:40" in f["text"] for f in en["facts"])


# --- S4: chỉ đổi quyền -------------------------------------------------------------------------
def s4_hits(changed=("permission",)):
    return [
        fim("554", "/usr/bin/labtest-suid", "added", "10:00:00.000", changed=None, perm="rwxr-xr-x"),
        fim("550", "/usr/bin/labtest-suid", "modified", "10:00:05.000", changed=list(changed) if changed is not None else None,
            perm_before="rwxr-xr-x", perm_after="rwsr-xr-x"),
        fim("553", "/usr/bin/labtest-suid", "deleted", "10:00:20.000"),
    ]


def test_s4_permission_only_change_not_t1554_but_suid_kept():
    _, _, mapping, _ = analyse(s4_hits())
    ids = tech_ids(mapping)
    assert "T1554" not in ids and "T1548.001" in ids
    assert any(s["id"] == "T1554" and s["reason"] == "permission_only_change" for s in mapping["suppressed"])


def test_s4_content_or_unknown_attrs_still_t1554():
    for changed in (["permission", "md5", "sha256"], ["size"], None):
        _, _, mapping, _ = analyse(s4_hits(changed))
        assert "T1554" in tech_ids(mapping), changed
        assert "T1548.001" in tech_ids(mapping)


# --- S6: PAM sudo không phải đăng nhập -----------------------------------------------------------
def test_s6_pam_sudo_group_line_has_no_login_wording():
    hits = [hit("5402", "sudo:  labuser : USER=root ; COMMAND=/bin/echo ok", ts="10:00:00.000", program="sudo",
                srcuser="labuser", dstuser="root", command="/bin/echo ok"),
            hit("5501", "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by labuser(uid=1000)",
                ts="10:00:00.200", program="sudo", desc="PAM: Login session opened."),
            hit("5502", "sudo: pam_unix(sudo:session): session closed for user root", ts="10:00:01.000", program="sudo",
                desc="PAM: Login session closed.")]
    aggregate = analysis_service.aggregate_alerts(hits)
    overrides = wf.group_description_overrides(aggregate, "vi")
    assert len(overrides) == 2 and all("không phải đăng nhập" in v for v in overrides.values())
    prompt, _ = analysis_service.format_window_for_llm(aggregate, description_overrides=overrides)
    group_lines = [line for line in prompt.splitlines() if line.startswith("Group ")]
    assert group_lines and not any("Login session" in line for line in group_lines)
    assert "PAM session của sudo (không phải đăng nhập)" in prompt
    en = wf.group_description_overrides(aggregate, "en")
    assert all("not a login" in v for v in en.values())
    # sshd là đăng nhập thật: giữ nguyên description
    ssh = analysis_service.aggregate_alerts([hit(
        "5501", "sshd: pam_unix(sshd:session): session opened for user labuser", program="sshd",
        desc="PAM: Login session opened.")])
    assert wf.group_description_overrides(ssh, "vi") == {}
    plain, _ = analysis_service.format_window_for_llm(ssh)
    assert "Login session opened" in plain


def test_s3_each_sudo_fact_starred_by_its_own_sample():
    bundle = analyse(s3_hits())[3]
    sudo = [f for f in bundle["facts"] if f["kind"] == "sudo_command"]
    assert len(sudo) == 3 and all(f["priority"] for f in sudo), [(f["id"], f["priority"]) for f in sudo]
    assert all("thay đổi cấu hình bảo mật" in f["priority_reason"] for f in sudo)
    assert [f["id"] for f in bundle["facts"] if f["priority"]] == [f["id"] for f in sudo]
    # lệnh sudo lành tính trong cùng nhóm 5402 không thừa hưởng ★ từ mẫu khác
    mixed = analyse([
        hit("5402", "sudo: labuser : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo x", ts="10:00:00.000",
            program="sudo", srcuser="labuser", dstuser="root", command="/usr/sbin/usermod -aG sudo x"),
        hit("5402", "sudo: labuser : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo ok", ts="10:00:30.000", program="sudo",
            srcuser="labuser", dstuser="root", command="/bin/echo ok")])[3]
    flags = {f["entities"]["commands"][0]: f["priority"] for f in mixed["facts"]}
    assert flags == {"/usr/sbin/usermod -aG sudo x": True, "/bin/echo ok": False}
