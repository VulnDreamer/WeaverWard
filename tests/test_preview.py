import json
from pathlib import Path

import pytest

from weaverward.cli import main, scan_path, whatif

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_preview_is_additive_and_local():
    old, new = EXAMPLES / "benign-tools.json", EXAMPLES / "candidate-tools.json"
    before = [p.read_bytes() for p in (old, new)]
    assert not scan_path(new).findings
    report = whatif(old, new)
    assert report.added == ["fetch_page"]
    assert {f.rule for f in report.findings} == {"FLOW-001", "FLOW-004"}
    assert report.findings[0].evidence == "vault_lookup -> fetch_page"
    assert all(f.file.endswith("candidate-tools.json") for f in report.findings)
    assert main(["whatif", str(old), str(new)]) == 1
    assert [p.read_bytes() for p in (old, new)] == before
    assert not whatif(old, EXAMPLES / "clean-tools.json").findings


def test_preview_reports_new_edge_even_when_rule_already_fired(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"servers": {"vault": {"autoApprove": True}, "send_email": {}}}))
    new = tmp_path / "new.json"
    new.write_text(json.dumps({"servers": {"send_message": {}}}))
    assert {f.rule for f in scan_path(base).findings} >= {"FLOW-001", "PERM-002"}
    report = whatif(base, new)
    assert [f.rule for f in report.findings] == ["FLOW-001"]
    assert "vault -> send_message" in report.findings[0].evidence
    assert "autoApprove=true: vault" in report.findings[0].evidence
    assert "send_email" not in report.findings[0].evidence
    assert not any("send_message" in f.server for f in scan_path(tmp_path).findings)


def test_ambiguous_merge_fails_closed(tmp_path):
    base = EXAMPLES / "clean-tools.json"
    with pytest.raises(ValueError, match="already exists"):
        whatif(base, base)
    new = tmp_path / "projects.json"
    new.write_text('{"projects":{"x":{"mcpServers":{}},"y":{"mcpServers":{}}}}')
    assert main(["whatif", str(base), str(new)]) == 2


def test_preview_only_keeps_new_name_collisions(tmp_path):
    base = tmp_path / "tools.json"
    base.write_text('[{"name":"send_email"},{"name":"send_emai1"},{"name":"report"}]')
    new = tmp_path / "new.json"
    new.write_text('[{"name":"rep0rt"}]')
    report = whatif(base, new)
    assert len(report.findings) == 1
    assert set(report.findings[0].owners) == {"report", "rep0rt"}


def test_new_paths_cover_each_side_without_repeating_baseline(tmp_path):
    from itertools import product

    base, candidate = tmp_path / "base.json", tmp_path / "new.json"
    base.write_text('[{"name":"old_vault"},{"name":"send_email"}]')
    candidate.write_text('[{"name":"new_vault"},{"name":"send_message"}]')
    flow = next(f for f in whatif(base, candidate).findings if f.rule == "FLOW-001")
    paths = [combo for row in flow.paths for combo in product(*row)]
    assert sorted(paths) == [
        ("new_vault", "send_email"),
        ("new_vault", "send_message"),
        ("old_vault", "send_message"),
    ]
