import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from weaverward.cli import render_sarif, scan_path

ROOT = Path(__file__).resolve().parents[1]


def test_sarif_structure():
    report = scan_path(ROOT / "examples" / "toxic-tools.json")
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "WeaverWard"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    result_ids = {r["ruleId"] for r in run["results"]}
    assert result_ids and result_ids <= rule_ids
    assert {"FLOW-001", "PERM-001"} <= result_ids
    assert all(
        r["level"] in ("error", "warning", "note") for r in run["results"]
    )


def test_own_skill_passes_own_audit():
    report = scan_path(ROOT / "SKILL.md")
    assert report.findings == []


def test_action_metadata_present():
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in action
    assert "weaverward scan" in action
