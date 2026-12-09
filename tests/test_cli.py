import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from weaverward.cli import check_server, load_mcp_config, scan_config

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-mcp.json"


def rules_for(findings, server):
    return {f.rule for f in findings if f.server == server}


def test_example_config_findings():
    report = scan_config(EXAMPLE)
    assert report.servers == ["notes", "remote-tools", "safe-local"]
    assert rules_for(report.findings, "notes") == {"CFG-001", "CFG-002"}
    assert rules_for(report.findings, "remote-tools") == {"CFG-004", "CFG-005"}
    assert rules_for(report.findings, "safe-local") == set()


def test_secret_value_never_in_finding():
    findings = check_server("s", {"env": {"API_KEY": "sk-super-secret-value"}})
    assert findings and "sk-super-secret-value" not in findings[0].message


def test_env_reference_is_not_plaintext():
    assert check_server("s", {"env": {"API_KEY": "${API_KEY}"}}) == []


def test_vscode_shape(tmp_path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"servers": {"a": {"command": "bash"}}}))
    assert list(load_mcp_config(cfg)) == ["a"]
    # shell launch is both a config risk (CFG-003) and a shell capability
    assert rules_for(scan_config(cfg).findings, "a") == {"CFG-003", "PERM-001"}
