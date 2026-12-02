"""Static guardrails for the manager-side group-deletion rule template."""

from pathlib import Path
import re
import xml.etree.ElementTree as ET


RULES_DIR = Path(__file__).resolve().parents[1] / "infra" / "wazuh" / "rules"
RULE_TEMPLATE = RULES_DIR / "group_deletion_rules.xml"


def _rules_by_id():
    root = ET.parse(RULE_TEMPLATE).getroot()
    return {rule.attrib["id"]: rule for rule in root.findall("rule")}


def _rule():
    return _rules_by_id()["100130"]


def _match_regex():
    match = _rule().find("match")
    assert match.attrib.get("type") == "pcre2"
    return re.compile(match.text)


def test_template_is_well_formed_and_defines_only_rule_100130():
    assert set(_rules_by_id()) == {"100130"}
    root = ET.parse(RULE_TEMPLATE).getroot()
    assert root.attrib["name"] == "local,syslog,adduser,"


def test_id_is_in_local_range_and_unique_across_rule_files():
    assert 100000 <= 100130 <= 120000
    other_ids = []
    for path in RULES_DIR.glob("*.xml"):
        if path == RULE_TEMPLATE:
            continue
        root = ET.parse(path).getroot()
        other_ids += [r.attrib["id"] for r in root.iter("rule")]
    assert "100130" not in other_ids


def test_level_mitre_no_duplicate_group_and_program_name():
    rule = _rule()
    assert rule.attrib["level"] == "5"
    assert [e.text for e in rule.findall("mitre/id")] == ["T1531"]
    # The outer group already carries adduser; an inner copy duplicates it.
    assert rule.find("group") is None
    assert "adduser" in ET.parse(RULE_TEMPLATE).getroot().attrib["name"].split(",")
    assert rule.findtext("program_name") == "^groupdel$|^userdel$"
    assert rule.findtext("description") == "Group deleted from the system."


def test_match_accepts_summary_and_userdel_group_lines():
    regex = _match_regex()
    assert regex.search("group 'lab-grp-test' removed")
    assert regex.search("removed group 'svc-lab' owned by 'svc-lab'")


def test_match_rejects_secondary_and_unrelated_lines():
    regex = _match_regex()
    for line in (
        "group 'x' removed from /etc/group",
        "group 'x' removed from /etc/gshadow",
        "removed shadow group 'x' owned by 'x'",
        "delete user 'x'",
    ):
        assert not regex.search(line), line
