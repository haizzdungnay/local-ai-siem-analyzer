"""Hồi quy từ lab noise 2026-12-01 (lành tính, dữ liệu development): giảm dương giả 5402 và 550.

Fixture là full_log/syscheck.diff thật của lab (docs/lab-run-2026-12-01-noise.md). Dùng hàm công khai
của playbooks (normalize_signals/select_branch), không sao chép regex. Invariant #12: regex chỉ chọn
nhánh medium/high/critical và chỉ nâng severity.
"""
import pytest

import playbooks

PREFIX = "Dec 1 13:12:44 lab-victim sudo: trnguyn : TTY=pts/0 ; PWD=/home/trnguyn ; USER=root ; COMMAND="


def _sudo(command):
    entry = playbooks.get_playbook("5402")
    extracted = {"agent.id": "001", "full_log": PREFIX + command, "data.srcuser": "trnguyn"}
    answers = playbooks.normalize_signals({}, entry, extracted)
    return answers, playbooks.select_branch(entry, answers)


def _sec(command):
    return _sudo(command)[0]["S_security_change"]["rule_answer"]


# ---- 5402 ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "/usr/sbin/visudo -cf /tmp/20-svc-restart",
    "/usr/sbin/visudo -c",
    "/usr/sbin/visudo -qc",
    "/usr/sbin/visudo --check",
    "/usr/sbin/visudo -f /etc/sudoers.d/20-svc-restart -c",
    "/usr/bin/cat /etc/sudoers.d/20-svc-restart",
    "/usr/bin/true",
    "/usr/bin/grep -nE report_changes|nodiff|journald /var/ossec/etc/ossec.conf",
    "/usr/bin/apt update",
    "/usr/bin/grep useradd /var/log/auth.log",
    "/usr/bin/stat /etc/passwd",
    "/usr/bin/diff /etc/sudoers /tmp/sudoers.bak",
    "/usr/bin/getent passwd svc-lab",
    "/usr/bin/passwd",
])
def test_5402_read_only_or_check_commands_do_not_match_security_change(command):
    assert _sec(command) == "no"
    assert _sudo(command)[1] == playbooks.UNKNOWN_BRANCH


@pytest.mark.parametrize("command", [
    "/usr/sbin/visudo -f /etc/sudoers.d/20-svc-restart",
    "/usr/bin/install -m 0440 -o root -g root /tmp/20-svc-restart /etc/sudoers.d/20-svc-restart",
    "/usr/bin/cp /tmp/20-svc-restart /etc/sudoers.d/20-svc-restart",
    "/usr/bin/rm /etc/sudoers.d/20-svc-restart /etc/cron.d/lab-backup",
    "/usr/bin/tee /etc/sudoers.d/x",
    "/usr/bin/sed -i s/a/b/ /etc/sudoers",
    "/usr/bin/vim /etc/sudoers",
    "/usr/bin/nano /etc/sudoers.d/20-svc-restart",
    "/usr/sbin/useradd -r -s /usr/sbin/nologin svc-lab",
    "/usr/sbin/userdel svc-lab",
    "/usr/sbin/groupadd lab", "/usr/sbin/groupdel lab", "/usr/sbin/groupmod -n a b",
    "/usr/bin/gpasswd -a svc-lab sudo", "/usr/sbin/chpasswd", "/usr/bin/chage -E 0 svc-lab",
    "/usr/sbin/newusers /tmp/users.txt",
    "/usr/bin/passwd svc-lab", "/usr/bin/passwd -l root",
    # đọc credential vẫn phải bị cờ
    "/usr/bin/cat /etc/shadow", "/usr/bin/less /etc/gshadow", "/usr/bin/grep root /etc/shadow",
    "/usr/bin/getent shadow root",
    # giữ hành vi cũ
    "/usr/bin/curl --version", "/bin/chmod u+s /tmp/x",
])
def test_5402_write_account_and_credential_read_commands_match_security_change(command):
    assert _sec(command) == "yes"
    assert _sudo(command)[1] == "B2_unusual_sudo_command_or_context"


def test_5402_sudo_i_root_shell_is_unchanged_and_still_b2():
    answers, branch = _sudo("/bin/bash")
    assert answers["S_root_shell"]["rule_answer"] == "yes"
    assert branch == "B2_unusual_sudo_command_or_context"


def test_5402_lab_counts_before_after():
    lab = [
        ("/bin/bash", False), ("/usr/sbin/visudo -cf /tmp/20-svc-restart", False),
        ("/usr/bin/install -m 0440 -o root -g root /tmp/20-svc-restart /etc/sudoers.d/20-svc-restart", True),
        ("/usr/sbin/visudo -f /etc/sudoers.d/20-svc-restart", True),
        ("/usr/bin/cp /tmp/20-svc-restart /etc/sudoers.d/20-svc-restart", True),
        ("/usr/bin/cat /etc/sudoers.d/20-svc-restart", False), ("/usr/bin/true", False),
        ("/usr/bin/rm /etc/sudoers.d/20-svc-restart /etc/cron.d/lab-backup", True),
        ("/usr/sbin/useradd -r -s /usr/sbin/nologin svc-lab", True), ("/usr/sbin/userdel svc-lab", True),
        ("/usr/bin/grep -nE report_changes|nodiff|journald /var/ossec/etc/ossec.conf", False),
        ("/usr/bin/apt update", False),
    ]
    flagged = [c for c, _ in lab if _sec(c) == "yes"]
    assert flagged == [c for c, expected in lab if expected]


# ---- 550 ----------------------------------------------------------------------------------------

NARROW_DIFF = ("1c1\n< trnguyn ALL=(root) NOPASSWD: /usr/bin/systemctl restart apache2\n---\n"
               "> trnguyn ALL=(root) NOPASSWD: /usr/bin/systemctl restart apache2, /usr/bin/systemctl reload apache2")
ATTACK_DIFF = "1a2\n> lab_nouser ALL=(ALL) NOPASSWD: ALL"


def _fim(diff, path="/etc/sudoers.d/20-svc-restart"):
    entry = playbooks.get_playbook("550")
    extracted = {"agent.id": "001", "syscheck.path": path, "syscheck.diff": diff,
                 "full_log": f"File '{path}' modified\nMode: realtime\nChanged attributes: size,mtime\n"}
    answers = playbooks.normalize_signals({}, entry, extracted)
    return answers, playbooks.select_branch(entry, answers)


def test_550_attack_diff_selects_high_b0():
    answers, branch = _fim(ATTACK_DIFF, "/etc/sudoers.d/99-lab")
    assert answers["S_full_sudo_grant"]["rule_answer"] == "yes"
    assert answers["S_suspicious_diff_content"]["rule_answer"] == "yes"
    assert branch == "B0_full_sudo_grant"
    assert playbooks.get_branch(playbooks.get_playbook("550"), branch)["severity"] == "high"


def test_550_narrow_nopasswd_diff_stays_b2():
    answers, branch = _fim(NARROW_DIFF)
    assert answers["S_full_sudo_grant"]["rule_answer"] == "no"
    assert answers["S_suspicious_diff_content"]["rule_answer"] == "yes"
    assert branch == "B2_unverified_config_modification"


@pytest.mark.parametrize("added,expected", [
    ("lab ALL=(ALL) NOPASSWD: ALL", "yes"),
    ("lab ALL=(ALL:ALL) NOPASSWD: ALL", "yes"),
    ("lab ALL=(ALL) ALL", "yes"),
    ("lab ALL=ALL", "yes"),                      # không runas = root
    ("lab ALL = NOPASSWD: ALL", "yes"),
    ("%admin ALL=(ALL) ALL", "yes"),
    ("lab ALL=(ALL) /usr/bin/systemctl restart x", "no"),
    ("lab ALL=/usr/bin/systemctl restart x", "no"),
    ("lab ALL=(ALL:ALL) ALL", "yes"),
    ("lab ALL=(root) ALL", "yes"),
    ("lab ALL=(root) NOPASSWD: ALL", "yes"),
    ("lab ALL=NOPASSWD: ALL", "yes"),
    ("%admins ALL=(ALL) NOPASSWD:ALL  # temp", "yes"),
    ("lab ALL=(ALL) NOPASSWD: SETENV: ALL", "yes"),
    ("lab ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart apache2", "no"),
    ("lab ALL=(ALL) /usr/bin/apt update", "no"),
    ("lab ALL=(root) NOPASSWD: /usr/bin/systemctl restart apache2, /usr/bin/systemctl reload apache2", "no"),
    ("lab ALL=(ALL) NOPASSWD: ALLOWED_CMDS", "no"),
    ("u ALL=(ALL) NOPASSWD: ALL, !/bin/su", "yes"),            # Nguyên 2026-12-01: ALL + phủ định vẫn là toàn quyền
    ("u ALL=(ALL:ALL) ALL, !/usr/bin/passwd root, !SHELLS", "yes"),
    ("u ALL=(root) NOPASSWD: /usr/bin/id, ALL", "yes"),
    ("u ALL=(root) NOPASSWD: /usr/bin/ALLOWED", "no"),
    ("trnguyn ALL=(root) NOPASSWD: /usr/bin/systemctl restart apache2, /usr/bin/systemctl reload apache2", "no"),
    ("u ALL=(ALL) /usr/bin/systemctl restart x", "no"),
    ("u ALL=ALL", "yes"),
    ("Cmnd_Alias EVERYTHING = ALL", "no"),
    ("Defaults env_reset", "no"),
    ("# lab ALL=(ALL) NOPASSWD: ALL", "no"),
    ("note: NOPASSWD: ALL", "no"),
    ("User_Alias ADMINS = a, ALL", "no"),
    ("lab ALL=(ALL) !ALL", "no"),
])
def test_550_full_sudo_grant_variants(added, expected):
    assert _fim(f"1a2\n> {added}")[0]["S_full_sudo_grant"]["rule_answer"] == expected


def test_550_removed_lines_not_flagged_for_negation_grants():
    for line in ("< u ALL=ALL", "< u ALL=(ALL) NOPASSWD: ALL, !/bin/su"):
        assert _fim(f"1d1\n{line}")[0]["S_full_sudo_grant"]["rule_answer"] == "no"


def test_550_negation_grant_selects_b0():
    assert _fim("1a2\n> u ALL=(ALL) NOPASSWD: ALL, !/bin/su")[1] == "B0_full_sudo_grant"


def test_550_removed_full_grant_is_not_flagged():
    diff = "2d1\n< lab ALL=(ALL) NOPASSWD: ALL"
    answers, branch = _fim(diff)
    assert answers["S_full_sudo_grant"]["rule_answer"] == "no"
    assert branch != "B0_full_sudo_grant"


def test_550_b0_is_signal_only_high_and_draft_branches_not_low():
    entry = playbooks.get_playbook("550")
    b0 = playbooks.get_branch(entry, "B0_full_sudo_grant")
    assert b0["select_if"] == {"any": ["S_full_sudo_grant"]} and b0["severity"] == "high"
    assert all(not b.get("select_if") for b in entry["branches"] if b["severity"] in {"low", "unknown"})
