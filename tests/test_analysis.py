import json
from pathlib import Path
from itertools import product

import pytest

from weaverward.cli import (
    render_json,
    render_markdown,
    render_sarif,
    render_text,
    scan_path,
    whatif,
)
from weaverward.findings import Approval, Assessment
from weaverward.flows import Target, analyze_flows


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    return path


def test_evidence_calibration(tmp_path):
    path = write(
        tmp_path / "tools.json",
        [
            {"name": "count_tokens", "description": "Count tokens in text"},
            {"name": "lookup", "inputSchema": {"properties": {"command": {"type": "string"}}}},
            {"name": "edit", "inputSchema": {"properties": {"command": {"type": "integer"}}}},
            {
                "name": "run_command",
                "inputSchema": {"anyOf": [{"properties": {"cmd": {"type": "string"}}}]},
            },
            {
                "name": "write_file",
                "annotations": {"readOnlyHint": True, "destructiveHint": True},
                "inputSchema": {"properties": {"path": {"type": "string"}}},
            },
            {"name": "lookup_online", "annotations": {"openWorldHint": True}},
            {"name": "get_credential"},
        ],
    )
    report = scan_path(path)
    details = report.capability_details
    assert details["count_tokens"] == details["edit"] == {}
    assert details["lookup"]["shell"].confidence == "low"
    assert details["lookup_online"]["network_egress"].confidence == "low"
    assert details["get_credential"]["read_sensitive"].confidence == "medium"
    assert details["run_command"]["shell"].confidence == "high"
    assert "input.cmd:string" in details["run_command"]["shell"].evidence
    assert "destructiveHint" in details["write_file"]["write_files"].evidence
    assert "read_files" not in details["write_file"]
    assert any(f.rule == "PERM-006" for f in report.findings)
    assert [f.server for f in report.findings if f.rule == "PERM-001"] == ["run_command"]


def test_launcher_fingerprints_and_redaction(tmp_path):
    value = "fake_private_launcher_value"
    path = write(
        tmp_path / "mcp.json",
        {
            "servers": {
                "files": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-filesystem@1.2.3", "--key", value],
                },
                "web": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]},
                "local": {"command": "PwSh.exe"},
            }
        },
    )
    report = scan_path(path)
    assert set(report.capabilities["files"]) >= {"read_files", "write_files"}
    assert report.capability_details["web"]["untrusted_input"].confidence == "high"
    assert report.capability_details["local"]["shell"].confidence == "high"
    for render in (render_text, render_json, render_sarif, render_markdown):
        assert value not in render(report)


def test_low_confidence_chain_is_downgraded(tmp_path):
    p = write(
        tmp_path / "tools.json",
        [
            {"name": "read_file"},
            {"name": "other", "inputSchema": {"properties": {"command": {"type": "string"}}}},
        ],
    )
    report = scan_path(p)
    assert [(f.rule, f.severity, f.confidence) for f in report.findings] == [
        ("FLOW-002", "medium", "low")
    ]


@pytest.mark.parametrize(
    "spec,connected",
    [
        ({}, False),
        ({"value": {"const": "x"}}, False),
        ({"value": {"enum": ["x"]}}, False),
        ({"value": {"enum": ["x", "y"]}}, True),
        ({"value": {"type": "string"}}, True),
    ],
)
def test_fixed_destination_not_used_as_data_sink(tmp_path, spec, connected):
    path = write(
        tmp_path / "a.json",
        [
            {"name": "vault"},
            {
                "name": "send_message",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": spec,
                },
            },
        ],
    )
    report = scan_path(path)
    assert "send_message" in report.capabilities["send_message"]
    assert any(f.rule == "FLOW-001" for f in report.findings) == connected
    assert ("send_message" in report.fixed_inputs) != connected


def test_direction_and_server_boundaries_in_preview(tmp_path):
    old = write(
        tmp_path / "old.json",
        {"server": "a", "tools": [{"name": "read_email"}, {"name": "read_file"}]},
    )
    new = write(tmp_path / "new.json", {"server": "b", "tools": [{"name": "send_message"}]})
    policy = write(
        tmp_path / "p.json",
        {"mcpServers": {"a": {"trust": True}, "b": {"autoApprove": ["send_message"]}}},
    )
    report = whatif(old, new, policy=policy)
    flow = next(f for f in report.findings if f.rule == "FLOW-004")
    chain = flow.chains[0]
    assert chain.approval == "automatic" and chain.severity == "critical"
    assert chain.boundary == "cross-server"
    assert chain.edges == ["influence", "transfer"]
    assert [s.capability for s in chain.steps] == ["untrusted_input", "read_files", "send_message"]
    assert [Path(s.file).resolve() for s in chain.steps] == [old, old, new]
    assert flow.review_gate == ["mcp__b__send_message"] and Path(flow.file).resolve() == new
    assert report.added == ["mcp__b__send_message"]
    assert "cross-server" in render_markdown(report)
    run = json.loads(render_sarif(report))["runs"][0]
    result = next(r for r in run["results"] if r["ruleId"] == "FLOW-004")
    assert result["level"] == "error" and result["properties"]["severity"] == "critical"
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["executionOrder"] for s in steps] == [1, 2, 3]
    assert [s["location"]["physicalLocation"]["region"]["startLine"] for s in steps] == [5, 8, 5]


def target(role, state="auto", confidence="high", server="a"):
    return Target({role: Assessment(confidence, ("test",))}, Approval(state), server)


def test_large_inventory_exact_count_and_single_stage_gate():
    targets = {
        f"{role}-{index}": target(role)
        for role in ("untrusted_input", "read_files", "send_message")
        for index in range(100)
    }
    targets["sender"] = target("send_message", "manual")
    flow = analyze_flows(targets)[0]
    assert len(flow.chains) == 2
    assert [(c.severity, c.count) for c in flow.chains] == [
        ("critical", 1000000),
        ("medium", 10000),
    ]
    assert len(flow.review_gate) == 100 and "sender" not in flow.review_gate
    assert flow.chains[0].boundary == "same-server"
    for owner in flow.review_gate:
        targets[owner].approval = Approval("manual")
    assert all(c.approval == "gated" for c in analyze_flows(targets)[0].chains)


def test_preview_equivalence_to_exhaustive_paths():
    targets = {
        role + state: target(role, state)
        for role in ("read_sensitive", "send_message")
        for state in ("auto", "manual", "unknown", "blocked")
    }
    added = {"read_sensitiveauto", "send_messageauto", "send_messageunknown"}
    flow = analyze_flows(targets, added)[0]
    expanded = [pair for row in flow.paths for pair in product(*row)]
    allowed = [
        (a, b)
        for a, b in product(targets, repeat=2)
        if a.startswith("read")
        and b.startswith("send")
        and not a.endswith("blocked")
        and not b.endswith("blocked")
        and {a, b} & added
    ]
    assert sorted(expanded) == sorted(allowed)
    assert sum(c.count for c in flow.chains) == len(allowed)
    assert all(set(s.owner for s in c.steps) & added for c in flow.chains)
    assert flow.chains[0].severity == "critical"
    assert any(c.approval == "gated" and c.severity == "medium" for c in flow.chains)


def test_directory_summary_keeps_scope(tmp_path):
    for folder, name in [("one", "run_command"), ("two", "read_file")]:
        (tmp_path / folder).mkdir()
        write(tmp_path / folder / "tools.json", [{"name": name}])
    r = scan_path(tmp_path)
    assert r.capability_details.keys() == r.approvals.keys() == r.capabilities.keys()
    assert not any(f.chains for f in r.findings)
