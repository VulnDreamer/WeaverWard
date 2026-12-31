"""Read-only loopback dashboard. No uploaded file is persisted or executed."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .approvals import MAPPINGS
from .audit import audit
from .inputs import parse_source
from .render import render_json

ROOT = Path(__file__).parent
LIMIT = 2_000_000


def analyze(item):
    path = Path("tools.toml" if item.get("toml") else "tools.json")
    source = parse_source(path, item["inventory"].lstrip("\ufeff"))
    data = source.data
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        root = data.get("result", {})
        options = [data[k] for k in (*MAPPINGS, "tools") if k in data]
        if isinstance(root, dict) and "tools" in root:
            options.append(root["tools"])
        if len(options) != 1 or "projects" in data:
            raise ValueError("Expected one inventory")
        entries = options[0]
    else:
        raise ValueError("Expected a mapping or list")
    if not isinstance(entries, (dict, list)) or not 1 <= len(entries) <= 300:
        raise ValueError("Expected 1-300 entries")
    policy = item.get("policy", "")
    settings = parse_source(Path("policy.json"), policy.lstrip("\ufeff")) if policy else None
    report = audit(source, policy=settings)
    if not report.servers or len(report.servers) > 300:
        raise ValueError("Expected 1-300 tools")
    result = json.loads(render_json(report))
    for finding in result["findings"]:
        finding.pop("evidence", None)
        finding.pop("paths", None)
    return {k: result[k] for k in (
        "findings", "servers", "approvals", "capabilities", "score", "counts"
    )}


def compare(payload):
    gate = payload.get("gate")
    if payload.get("demo") is True:
        tools = (ROOT / "review-tools.fixture").read_text(encoding="utf-8")
        policy = (ROOT / "review-policy.fixture").read_text(encoding="utf-8")
        auto = json.loads(policy)
        auto["permissions"].pop("ask")
        payload = {
            "before": {"inventory": tools, "policy": json.dumps(auto, indent=2)},
            "after": {"inventory": tools, "policy": policy},
        }
    before, after = (analyze(payload[key]) for key in ("before", "after"))
    if gate:
        if gate not in after["servers"] or not gate.startswith("mcp__") or any(
            c in gate for c in "*?[]"
        ):
            raise ValueError("A qualified exact tool name is required")
        simulated = payload["after"].copy()
        policy = parse_source(Path("policy.json"), simulated.get("policy") or "{}").data
        policy.setdefault("permissions", {}).setdefault("ask", []).append(gate)
        simulated["policy"] = json.dumps(policy, indent=2)
        before, after = after, analyze(simulated)
        if after["approvals"][gate]["state"] != "manual":
            raise ValueError("Policy did not resolve to manual")
    return {"before": before, "after": after}


_lock = threading.Lock()


def history(action, entry=None, directory=None):
    """Retain numeric summaries only. A new port does not reset saved reviews."""
    root = directory or Path.home() / ".weaverward"
    path = root / "reviews.json"
    with _lock:
        records = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        if action == "list":
            return records
        if action == "clear":
            records = []
        elif action == "save":
            fields = {"before": 100, "after": 100, "tools": 300, "risk": 10**7}
            if set(entry) != set(fields) or any(
                type(entry[k]) is not int or not 0 <= entry[k] <= v for k, v in fields.items()
            ):
                raise ValueError("Invalid numeric summary")
            records = records[-29:] + [dict(entry, date=datetime.now(timezone.utc).isoformat())]
        else:
            raise ValueError("Unknown action")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=root, delete=False, mode="w") as tmp:
            json.dump(records, tmp)
        try:
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        return records


class Dashboard(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def allowed(self):
        host = f"127.0.0.1:{self.server.server_port}"
        return self.headers.get("Host") == host and (
            self.command == "GET" or self.headers.get("Origin") == f"http://{host}"
        )

    def reply(self, data, status=200, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/" or not self.allowed():
            return self.reply(b"{}", 404)
        self.reply((ROOT / "dashboard.html").read_bytes(), mime="text/html")

    def do_POST(self):
        if self.path not in {"/compare", "/history"} or not self.allowed():
            return self.reply(b"{}", 403)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= LIMIT or self.headers.get_content_type() != "application/json":
                return self.reply(b"{}", 413)
            payload = json.loads(self.rfile.read(size))
            if self.path == "/history":
                result = history(payload["action"], payload.get("entry"))
            else:
                result = compare(payload)
            data = json.dumps(result).encode()
        except Exception:
            return self.reply(b"{}", 422)
        self.reply(data)


def serve(port=0, open_browser=True):
    with ThreadingHTTPServer(("127.0.0.1", port), Dashboard) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"WeaverWard | {url} | Ctrl+C to stop", flush=True)
        if open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
