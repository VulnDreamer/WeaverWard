"""WeaverWard CLI.

v0.1 scaffold: MCP config parsing + CFG-* configuration rules.
INJ/PERM/NAME/FLOW rule families land incrementally; see PROJECT_PLAN.

Design constraints:
- Fully offline. This module must never make a network call.
- Secret values are never printed; findings reference key names only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|access[_-]?token|auth|bearer|credential|password|passwd|"
    r"private[_-]?key|secret|session|token)",
    re.IGNORECASE,
)
# Values that look like references rather than literal secrets.
REFERENCE_RE = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>)$")
PINNED_PKG_RE = re.compile(r"@\d+\.\d+\.\d+")


@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low
    server: str
    message: str
    fix: str


@dataclass
class Report:
    source: str
    servers: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def load_mcp_config(path: Path) -> dict[str, dict]:
    """Return the mcpServers mapping from a client config file.

    Accepts Claude Desktop / Cursor (`mcpServers`) and VS Code (`servers`)
    shapes. Raises ValueError on unrecognized structure.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config root is not a JSON object")
    for key in ("mcpServers", "servers", "context_servers"):
        servers = data.get(key)
        if isinstance(servers, dict):
            return servers
    raise ValueError("no mcpServers/servers mapping found in config")


def check_server(name: str, cfg: dict) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(cfg, dict):
        return findings

    # CFG-001: plaintext secrets in env / headers (names only, never values).
    for section in ("env", "headers"):
        block = cfg.get(section)
        if isinstance(block, dict):
            for key, value in block.items():
                if (
                    SECRET_KEY_RE.search(str(key))
                    and isinstance(value, str)
                    and value
                    and not REFERENCE_RE.match(value.strip())
                ):
                    findings.append(
                        Finding(
                            "CFG-001",
                            "high",
                            name,
                            f"plaintext secret in {section}.{key} (value redacted)",
                            "Move the secret to an environment reference "
                            "(${VAR}) or your OS credential store, then rotate it.",
                        )
                    )

    command = str(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", []) if isinstance(cfg.get("args"), list)]

    # CFG-002: unpinned package fetched at launch (rug-pull surface).
    if command in ("npx", "uvx", "pnpm", "bunx") and args:
        pkgs = [a for a in args if not a.startswith("-")]
        for pkg in pkgs:
            if not PINNED_PKG_RE.search(pkg) and not pkg.startswith((".", "/")):
                findings.append(
                    Finding(
                        "CFG-002",
                        "medium",
                        name,
                        f"unpinned package fetched at launch via {command}: {pkg}",
                        "Pin an exact version (pkg@x.y.z) so a silent "
                        "upstream change cannot alter tool definitions.",
                    )
                )

    # CFG-003: shell as the server command.
    if Path(command).name in ("sh", "bash", "zsh", "cmd", "powershell"):
        findings.append(
            Finding(
                "CFG-003",
                "high",
                name,
                f"server launched through a shell ({command})",
                "Invoke the server binary directly; a shell wrapper widens "
                "the command-injection surface.",
            )
        )

    # CFG-004: remote server over plain HTTP or without any auth header.
    url = cfg.get("url")
    if isinstance(url, str) and url:
        if url.startswith("http://"):
            findings.append(
                Finding(
                    "CFG-004",
                    "high",
                    name,
                    "remote MCP server over plain HTTP",
                    "Use HTTPS so tool definitions cannot be altered in transit.",
                )
            )
        headers = cfg.get("headers")
        has_auth = isinstance(headers, dict) and any(
            SECRET_KEY_RE.search(str(k)) for k in headers
        )
        if not has_auth:
            findings.append(
                Finding(
                    "CFG-005",
                    "medium",
                    name,
                    "remote MCP server with no authentication header configured",
                    "Configure authentication, or confirm the endpoint is "
                    "intended to be public and read-only.",
                )
            )

    return findings


def scan_config(path: Path) -> Report:
    servers = load_mcp_config(path)
    report = Report(source=str(path), servers=sorted(servers))
    for name in report.servers:
        report.findings.extend(check_server(name, servers[name]))
    return report


def render_text(report: Report) -> str:
    lines = [
        f"WeaverWard scan — {report.source}",
        f"servers: {len(report.servers)} ({', '.join(report.servers) or 'none'})",
        "",
    ]
    if not report.findings:
        lines.append("No findings. (CFG rules only in this build.)")
    for f in report.findings:
        lines.append(f"[{f.severity.upper()}] {f.rule} {f.server}: {f.message}")
        lines.append(f"        fix: {f.fix}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="weaverward",
        description="Offline, explainable security auditor for AI agent tools.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="audit an MCP config file")
    scan.add_argument("path", help="path to an MCP client config JSON")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = scan_config(Path(args.path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"weaverward: cannot scan {args.path}: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "source": report.source,
                        "servers": report.servers,
                        "findings": [vars(f) for f in report.findings],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(render_text(report))
        return 1 if any(f.severity == "high" for f in report.findings) else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
