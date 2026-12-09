"""WeaverWard CLI.

Inputs: MCP client configs (CFG-* rules), tools/list exports and skill
documents (INJ-* rules), or a directory containing any of those.
PERM/NAME/FLOW rule families land incrementally.

Design constraints:
- Fully offline. This module must never make a network call.
- Secret values are never printed; findings reference key names only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from .findings import Finding, Report
from .rules_inj import scan_text
from .rules_perm import classify, flow_findings, name_findings, perm_findings

__all__ = ["Finding", "Report", "main", "scan_config", "scan_path"]

SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|access[_-]?token|auth|bearer|credential|password|passwd|"
    r"private[_-]?key|secret|session|token)",
    re.IGNORECASE,
)
# Values that look like references rather than literal secrets.
REFERENCE_RE = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>)$")
PINNED_PKG_RE = re.compile(r"@\d+\.\d+\.\d+")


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
        cfg = servers[name] if isinstance(servers[name], dict) else {}
        report.findings.extend(check_server(name, cfg))
        hint_texts = [
            str(cfg.get("command", "")),
            " ".join(str(a) for a in cfg.get("args", []) if isinstance(cfg.get("args"), list)),
            str(cfg.get("url", "")),
        ]
        caps = classify(name, hint_texts)
        if cfg.get("url"):
            caps.add("network_egress")
        report.capabilities[name] = sorted(caps)
        report.findings.extend(perm_findings(name, caps, hint_texts))
    report.findings.extend(name_findings(report.servers))
    return report


def _tool_texts(tool: dict) -> list[tuple[str, str]]:
    """(location, text) pairs for every agent-facing string in a tool."""
    texts: list[tuple[str, str]] = []
    if isinstance(tool.get("description"), str):
        texts.append(("tool description", tool["description"]))
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    if isinstance(schema, dict):
        if isinstance(schema.get("description"), str):
            texts.append(("input schema description", schema["description"]))
        props = schema.get("properties")
        if isinstance(props, dict):
            for param, spec in props.items():
                if isinstance(spec, dict) and isinstance(spec.get("description"), str):
                    texts.append((f"parameter '{param}' description", spec["description"]))
    return texts


def scan_tools(path: Path, data: object) -> Report:
    """Audit a tools/list export: {"tools": [...]} or a bare list."""
    tools = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(tools, list):
        raise ValueError("no tools list found")
    report = Report(source=str(path))
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "<unnamed>"))
        report.servers.append(name)
        texts = _tool_texts(tool)
        for location, text in texts:
            report.findings.extend(scan_text(text, owner=name, location=location))
        caps = classify(name, [text for _loc, text in texts])
        report.capabilities[name] = sorted(
            set(report.capabilities.get(name, [])) | caps
        )
        report.findings.extend(
            perm_findings(name, caps, [text for _loc, text in texts])
        )
    report.findings.extend(name_findings(report.servers))
    report.servers.sort()
    return report


def scan_document(path: Path) -> Report:
    """Audit a skill / instruction document (SKILL.md and friends)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    report = Report(source=str(path), servers=[path.name])
    report.findings.extend(scan_text(text, owner=path.name, location="document"))
    return report


_CONFIG_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp_settings.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
}


def scan_path(path: Path, _top: bool = True) -> Report:
    """Dispatch on file type; directories are scanned recursively.

    FLOW findings are computed once, at the outermost level, over the
    merged capability graph.
    """
    if path.is_dir():
        report = Report(source=str(path))
        for child in sorted(path.rglob("*")):
            if not child.is_file() or any(
                part.startswith(".git") for part in child.parts
            ):
                continue
            if child.name in _CONFIG_NAMES or child.name == "SKILL.md" or (
                child.suffix == ".json"
            ):
                try:
                    sub = scan_path(child, _top=False)
                except (OSError, ValueError, json.JSONDecodeError):
                    continue
                report.servers.extend(sub.servers)
                report.findings.extend(sub.findings)
                for owner, caps in sub.capabilities.items():
                    report.capabilities[owner] = sorted(
                        set(report.capabilities.get(owner, [])) | set(caps)
                    )
        report.servers = sorted(set(report.servers))
    elif path.suffix.lower() in (".md", ".markdown", ".txt"):
        report = scan_document(path)
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and any(
            isinstance(data.get(k), dict)
            for k in ("mcpServers", "servers", "context_servers")
        ):
            report = scan_config(path)
        else:
            report = scan_tools(path, data)
    if _top:
        report.findings.extend(
            flow_findings(
                {owner: set(caps) for owner, caps in report.capabilities.items()}
            )
        )
    return report


_SEVERITY_PENALTY = {"high": 25, "medium": 10, "low": 3}


def score(report: Report) -> int:
    return max(
        0, 100 - sum(_SEVERITY_PENALTY.get(f.severity, 0) for f in report.findings)
    )


def render_text(report: Report) -> str:
    lines = [
        f"WeaverWard scan — {report.source}",
        f"targets: {len(report.servers)} ({', '.join(report.servers) or 'none'})",
        f"score: {score(report)}/100",
    ]
    caps_lines = [
        f"  {owner}: {', '.join(caps)}"
        for owner, caps in sorted(report.capabilities.items())
        if caps
    ]
    if caps_lines:
        lines.append("capabilities:")
        lines.extend(caps_lines)
    lines.append("")
    if not report.findings:
        lines.append("No findings.")
    for f in report.findings:
        lines.append(f"[{f.severity.upper()}] {f.rule} {f.server}: {f.message}")
        if f.evidence:
            lines.append(f'        evidence: "{f.evidence}"')
        lines.append(f"        fix: {f.fix}")
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    lines = [
        "# WeaverWard report",
        "",
        f"- Source: `{report.source}`",
        f"- Targets: {', '.join(report.servers) or 'none'}",
        f"- Score: **{score(report)}/100**",
        "",
    ]
    caps_lines = [
        f"- `{owner}`: {', '.join(caps)}"
        for owner, caps in sorted(report.capabilities.items())
        if caps
    ]
    if caps_lines:
        lines.append("## Capability graph")
        lines.append("")
        lines.extend(caps_lines)
        lines.append("")
    if not report.findings:
        lines.append("No findings.")
    for f in report.findings:
        lines.append(f"## [{f.severity.upper()}] {f.rule} — {f.server}")
        lines.append("")
        lines.append(f.message)
        if f.evidence:
            lines.append("")
            lines.append(f"> {f.evidence}")
        lines.append("")
        lines.append(f"**Fix:** {f.fix}")
        lines.append("")
    return "\n".join(lines)


_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def render_sarif(report: Report) -> str:
    """SARIF 2.1.0 for GitHub Code Scanning and other SARIF consumers."""
    from . import __version__

    rules = []
    seen: set[str] = set()
    for f in report.findings:
        if f.rule not in seen:
            seen.add(f.rule)
            rules.append(
                {
                    "id": f.rule,
                    "name": f.rule.replace("-", ""),
                    "shortDescription": {"text": f"{f.rule} finding"},
                    "fullDescription": {"text": f.fix},
                    "defaultConfiguration": {
                        "level": _SARIF_LEVEL.get(f.severity, "warning")
                    },
                }
            )
    results = [
        {
            "ruleId": f.rule,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {
                "text": f"[{f.server}] {f.message}"
                + (f' Evidence: "{f.evidence}"' if f.evidence else "")
                + f" Fix: {f.fix}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source},
                        "region": {"startLine": 1},
                    }
                }
            ],
        }
        for f in report.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WeaverWard",
                        "version": __version__,
                        "informationUri": "https://github.com/VulnDreamer/WeaverWard",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="weaverward",
        description="Offline, explainable security auditor for AI agent tools.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan", help="audit an MCP config, tools/list export, skill, or directory"
    )
    scan.add_argument("path", help="file or directory to audit")
    scan.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
    )
    scan.add_argument("--output", help="write the report to this file")
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = scan_path(Path(args.path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"weaverward: cannot scan {args.path}: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            rendered = json.dumps(
                {
                    "source": report.source,
                    "servers": report.servers,
                    "capabilities": report.capabilities,
                    "score": score(report),
                    "findings": [vars(f) for f in report.findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        elif args.format == "markdown":
            rendered = render_markdown(report)
        elif args.format == "sarif":
            rendered = render_sarif(report)
        else:
            rendered = render_text(report)
        if args.output:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
            print(f"report written to {args.output} (score {score(report)}/100)")
        else:
            print(rendered)
        return 1 if any(f.severity == "high" for f in report.findings) else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
