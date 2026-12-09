import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from weaverward.cli import scan_path
from weaverward.rules_perm import classify, flow_findings, name_findings

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def rules(findings):
    return {f.rule for f in findings}


def test_toxic_combination():
    report = scan_path(EXAMPLES / "toxic-tools.json")
    found = rules(report.findings)
    # individually dangerous capabilities
    assert {"PERM-001", "PERM-002", "PERM-004"} <= found
    # combinations: sensitive+egress, read+shell, read+write+egress
    assert {"FLOW-001", "FLOW-002", "FLOW-003"} <= found
    # no injection phrasing in these plain descriptions
    assert not any(r.startswith("INJ-") for r in found)


def test_benign_surface_no_flow():
    report = scan_path(EXAMPLES / "benign-tools.json")
    assert not any(f.rule.startswith("FLOW-") for f in report.findings)


def test_flow_needs_both_sides():
    assert flow_findings({"a": {"read_sensitive"}}) == []
    assert flow_findings({"a": {"network_egress"}}) == []
    both = flow_findings({"a": {"read_sensitive"}, "b": {"send_message"}})
    assert rules(both) == {"FLOW-001"}


def test_name_shadowing():
    found = rules(name_findings(["read_file", "read_file", "send_email", "send_emai1"]))
    assert "NAME-001" in found  # exact duplicate
    assert "NAME-002" in found  # confusable lookalike
    assert name_findings(["read_file", "write_file", "get_weather"]) == []


def test_classify_chinese():
    caps = classify("tool", ["执行 shell 命令并发送邮件"])
    assert "shell" in caps and "send_message" in caps
