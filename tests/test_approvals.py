import json
from pathlib import Path

import pytest

from weaverward.cli import main, render_json, render_sarif, scan_path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
TOOLS = EXAMPLES / "review-tools.json"
NAMES = ["mcp__inbox__read_email", "mcp__workspace__read_file", "mcp__outbox__send_message"]


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "permissions,approval,severity",
    [
        ({}, "unknown", "high"),
        ({"allow": ["mcp__*"]}, "unknown", "high"),
        ({"allow": [NAMES[0]]}, "partial", "high"),
        ({"allow": NAMES}, "automatic", "critical"),
        ({"allow": NAMES, "ask": ["mcp__outbox__send_*"]}, "gated", "medium"),
        ({"allow": NAMES, "ask": ["mcp__*"]}, "manual", "low"),
    ],
)
def test_same_inventory_changes_with_effective_approval(tmp_path, permissions, approval, severity):
    settings = write(tmp_path / "settings.json", {"permissions": permissions})
    report = scan_path(TOOLS, policy=settings)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.chains[0].approval == approval
    assert finding.severity == severity
    assert (finding.review_gate == [NAMES[-1]]) == (approval == "automatic")
    assert finding.confidence == "high"
    assert main(["scan", str(TOOLS), "--policy", str(settings), "--fail-on", "critical"]) == int(
        severity == "critical"
    )
    assert main(["scan", str(TOOLS), "--policy", str(settings)]) == int(
        severity in {"high", "critical"}
    )


def test_deny_precedes_ask_and_allow_and_preserves_rule_location(tmp_path):
    settings = write(
        tmp_path / "policy.json",
        {"permissions": {"deny": ["mcp__outbox__*"], "allow": NAMES, "ask": NAMES}},
    )
    r = scan_path(TOOLS, policy=settings)
    assert not r.findings
    blocked = r.approvals[NAMES[-1]]
    assert (blocked.state, blocked.reason, blocked.line) == ("blocked", "permissions.deny", 4)
    assert Path(blocked.file).resolve() == settings
    assert all(r.approvals[n].state == "manual" for n in NAMES[:-1])


@pytest.mark.parametrize(
    "field,value,state",
    [
        ("alwaysAllow", ["send_message"], "auto"),
        ("autoApprove", ["send_message"], "auto"),
        ("autoApprove", ["send"], "unknown"),
        ("alwaysAllow", ["*"], "unknown"),
        ("trust", True, "auto"),
        ("trust", False, "unknown"),
        ("enabled", False, "blocked"),
        ("disabled", True, "blocked"),
        ("includeTools", ["other"], "blocked"),
        ("disabled_tools", ["send_message"], "blocked"),
        ("enabled_tools", ["send_message"], "unknown"),
    ],
)
def test_field_scope(tmp_path, field, value, state):
    p = write(tmp_path / "policy.json", {"mcpServers": {"outbox": {field: value}}})
    report = scan_path(TOOLS, policy=p)
    assert report.approvals[NAMES[-1]].state == state
    assert report.approvals[NAMES[0]].state == "unknown"
    assert bool(report.findings) == (state != "blocked")


def test_automated_reviewer_does_not_guarantee_human_gate(tmp_path):
    p = write(
        tmp_path / "settings.json",
        {
            "approvals_reviewer": "auto_review",
            "mcp_servers": {"outbox": {"default_tools_approval_mode": "prompt"}},
        },
    )
    report = scan_path(TOOLS, policy=p)
    assert report.approvals[NAMES[-1]].state == "unknown"
    assert report.findings[0].severity == "high"


def test_serverless_export_cannot_inherit_named_policy(tmp_path):
    p = write(tmp_path / "settings.json", {"permissions": {"allow": ["mcp__a__*"]}})
    tool = write(tmp_path / "t.json", [{"name": "send_message"}])
    report = scan_path(tool, policy=p)
    assert report.approvals["send_message"].state == "unknown"
    assert "identity" in report.approvals["send_message"].reason


def test_codex_override_and_filter_precedence(tmp_path):
    p = tmp_path / "approvals.toml"
    p.write_text(
        """[mcp_servers.outbox]
default_tools_approval_mode = "approve"
[mcp_servers.outbox.tools.send_message]
approval_mode = "prompt"
[mcp_servers.workspace]
default_tools_approval_mode = "writes"
[mcp_servers.inbox]
enabled_tools = ["read_email"]
disabled_tools = ["read_email"]
""",
        encoding="utf-8",
    )
    r = scan_path(TOOLS, policy=p)
    assert r.approvals[NAMES[-1]].state == "manual"
    assert r.approvals[NAMES[-1]].line == 4
    assert r.approvals[NAMES[1]].state == "unknown"
    assert r.approvals[NAMES[0]].state == "blocked"
    assert not r.findings


def test_server_without_tools_does_not_expand_partial_allowlist(tmp_path):
    p = write(
        tmp_path / "mcp.json",
        {
            "servers": {
                "vault": {"alwaysAllow": ["list_public"]},
                "send_email": {"trust": True},
            }
        },
    )
    r = scan_path(p)
    assert r.approvals["vault"].state == "unknown"
    assert "inventory" in r.approvals["vault"].reason
    assert next(f for f in r.findings if f.rule == "FLOW-001").severity == "high"


def test_project_specific_permissions_do_not_bleed(tmp_path):
    p = write(
        tmp_path / ".claude.json",
        {
            "projects": {
                "x": {"mcpServers": {"vault": {"trust": True}, "send_email": {"trust": True}}},
                "y": {
                    "mcpServers": {"vault": {"trust": True}, "send_email": {"trust": True}},
                    "permissions": {"deny": ["mcp__send_email__*"]},
                },
            }
        },
    )
    r = scan_path(p)
    assert [f.scope for f in r.findings if f.chains] == ["projects/x/mcpServers"]
    assert r.approvals["projects/y/mcpServers::send_email"].state == "blocked"
    assert any(f.rule == "APP-001" for f in r.findings)


def test_untrusted_tool_does_not_set_its_own_approval(tmp_path):
    p = write(
        tmp_path / "tools.json",
        {
            "server": "host",
            "permissions": {"deny": ["*"]},
            "tools": [{"name": "run_command", "autoApprove": True, "annotations": {"trust": True}}],
        },
    )
    r = scan_path(p)
    assert r.approvals["mcp__host__run_command"].state == "unknown"
    assert [f.rule for f in r.findings] == ["PERM-001"]


def test_explicit_policy_is_read_only_single_scope_and_redacted(tmp_path):
    hidden = "policy_placeholder_literal"
    p = write(
        tmp_path / "settings.json",
        {"mcpServers": {"outbox": {"env": {"API_KEY": hidden}, "trust": True}}},
    )
    original = p.read_bytes()
    r = scan_path(TOOLS, policy=p)
    for render in (render_json, render_sarif):
        assert hidden not in render(r)
    assert main(["scan", str(TOOLS), "--policy", str(p), "--output", str(p)]) == 2
    assert main(["scan", str(tmp_path), "--policy", str(p)]) == 2
    assert main(["scan", str(TOOLS), "--policy", str(tmp_path / "missing.json")]) == 2
    assert p.read_bytes() == original


@pytest.mark.parametrize(
    "settings",
    [
        {"mcpServers": {"outbox": {"autoApprove": "yes"}}},
        {"mcpServers": {"outbox": {"trust": "false"}}},
        {"permissions": {"deny": "bad"}},
        {"projects": {}},
        {"unrelated": True},
    ],
)
def test_invalid_policy_returns_input_error(tmp_path, settings):
    p = write(tmp_path / "policy.json", settings)
    assert main(["scan", str(TOOLS), "--policy", str(p)]) == 2
