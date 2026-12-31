import json

import pytest

from weaverward.dashboard import analyze, compare


def test_demo_comparison():
    result = compare({"demo": True})
    assert result["before"]["score"] == 60
    assert result["after"]["score"] == 90
    assert result["before"]["findings"][0]["review_gate"] == ["mcp__outbox__send_message"]
    assert result["after"]["findings"][0]["chains"][0]["steps"][-1]["approval"]["line"] == 8


def test_simulate_is_ephemeral():
    tool = "mcp__workspace__read_file"
    result = compare({"demo": True, "gate": tool})
    assert result["after"]["approvals"][tool]["state"] == "manual"
    assert compare({"demo": True})["after"]["approvals"][tool]["state"] == "auto"


def test_client_config_and_no_raw_input():
    result = analyze({"inventory": '[mcp_servers.books]\ncommand="example"\n'
                                   '[mcp_servers.books.env]\nTOKEN="fixture-value"', "toml": True})
    assert result["servers"] == ["books"]
    assert "fixture-value" not in json.dumps(result)


@pytest.mark.parametrize("value", ["[]", "null", "{}", '{"tools":[],"tools":[]}'])
def test_reject_invalid(value):
    with pytest.raises(ValueError):
        analyze({"inventory": value})


def test_gate_must_exist():
    with pytest.raises(ValueError):
        compare({"demo": True, "gate": "mcp__all__*"})


def test_history_retention_and_privacy(tmp_path):
    from weaverward.dashboard import history
    entry = {"before": 60, "after": 90, "risk": 0, "tools": 3}
    for n in range(35):
        history("save", dict(entry, tools=n), tmp_path)
    saved = history("list", directory=tmp_path)
    assert len(saved) == 30 and saved[0]["tools"] == 5
    for invalid in [dict(entry, content="raw"), dict(entry, risk=-1), dict(entry, tools=True)]:
        with pytest.raises(ValueError):
            history("save", invalid, tmp_path)
    assert history("clear", directory=tmp_path) == []
