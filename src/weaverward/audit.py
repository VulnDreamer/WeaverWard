"""Audit one declared tool surface at a time. No execution or discovery of hosts."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Finding, Report
from .inputs import Key, Source, load_source
from .rules_cfg import check_server, server_capabilities
from .rules_inj import scan_text
from .rules_perm import classify, flow_findings, name_findings, perm_findings

_MAPPINGS = ("mcpServers", "servers", "context_servers", "mcp_servers")
_LISTS = ("tools", "prompts", "resources")


class Unrelated(ValueError):
    """Well-formed data without a supported agent surface."""


def display_path(path: Path) -> str:
    try:
        return path.absolute().relative_to(Path.cwd()).as_posix()
    except ValueError:
        return path.as_posix()


@dataclass
class Surface:
    scope: str
    names: list[str] = field(default_factory=list)
    caps: dict[str, set[str]] = field(default_factory=dict)
    locations: dict[str, tuple[str, int]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    auto: set[str] = field(default_factory=set)

    def register(self, name, source, key, caps, findings):
        self.names.append(name)
        self.caps.setdefault(name, set()).update(caps)
        path = display_path(source.path)
        self.locations[name] = path, source.line(*key)
        for finding in findings:
            finding.file = path
            finding.scope = self.scope
        self.findings.extend(findings)

    def summarize(self, report: Report, *, added: set[str] | None = None, qualified=False):
        for name in sorted(self.caps):
            label = f"{self.scope}::{name}" if qualified else name
            report.servers.append(label)
            report.capabilities[label] = sorted(self.caps[name])
        report.findings.extend(self.findings)
        combined = name_findings(self.names) + flow_findings(self.caps, added=added)
        for finding in combined:
            owners = finding.owners or (finding.server,)
            anchor = next((n for n in owners if added is None or n in added), None)
            if anchor is None:
                continue
            finding.file, finding.line = self.locations[anchor]
            finding.scope = self.scope
            auto = self.auto.intersection(owners)
            if auto and finding.rule.startswith("FLOW-"):
                finding.evidence += " (autoApprove=true: " + ", ".join(sorted(auto)) + ")"
            report.findings.append(finding)


def _mappings(data: object) -> Iterator[tuple[Key, dict]]:
    if not isinstance(data, dict):
        return
    for key in _MAPPINGS:
        if key in data:
            if not isinstance(data[key], dict):
                raise ValueError(f"expected a mapping for {key}")
            yield (key,), data[key]
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project, entry in projects.items():
            if isinstance(entry, dict) and "mcpServers" in entry:
                if not isinstance(entry["mcpServers"], dict):
                    raise ValueError("expected a project server mapping")
                yield ("projects", project, "mcpServers"), entry["mcpServers"]


def load_mcp_config(path: Path) -> dict[str, dict]:
    groups = list(_mappings(load_source(path).data))
    if len(groups) != 1:
        raise ValueError("expected one server mapping")
    return groups[0][1]


def _config(source: Source, prefix: Key, servers: dict) -> Surface:
    group = Surface("/".join(str(k) for k in prefix))
    for name, cfg in servers.items():
        if not name or not isinstance(cfg, dict):
            raise ValueError("invalid MCP server entry")
        key = (*prefix, name)

        def line(*tail, key=key):
            return source.line(*key, *tail)

        findings = check_server(name, cfg, line=line)
        caps, hints = server_capabilities(name, cfg)
        for finding in perm_findings(name, caps, hints):
            finding.line = line("command") if "command" in cfg else line()
            findings.append(finding)
        if cfg.get("autoApprove") is True:
            group.auto.add(name)
        group.register(name, source, key, caps, findings)
    return group


def _strings(value: object, key: Key = ()) -> Iterator[tuple[Key, str]]:
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, list):
        for i, entry in enumerate(value):
            yield from _strings(entry, (*key, i))
    elif isinstance(value, dict):
        for name, entry in value.items():
            yield from _strings(entry, (*key, name))


def _metadata(item: dict) -> Iterator[tuple[Key, str]]:
    for field_name in (
        "description",
        "title",
        "inputSchema",
        "input_schema",
        "outputSchema",
        "output_schema",
        "arguments",
        "annotations",
    ):
        if field_name in item:
            yield from _strings(item[field_name], (field_name,))


def _tools(source: Source, prefix: Key, items: list, kind: str) -> Surface:
    group = Surface(kind)
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError(f"invalid {kind} entry at index {i}")
        name = item["name"]
        key = (*prefix, i)
        findings = []
        texts = []
        for tail, text in _metadata(item):
            location = ".".join(map(str, tail))
            for finding in scan_text(text, name, location):
                finding.line = source.line(*key, *tail)
                findings.append(finding)
            if tail[-1] in {"title", "description"}:
                texts.append(text)
        caps = classify(name, texts) if kind == "tools" else set()
        for finding in perm_findings(name, caps, texts) if kind == "tools" else ():
            finding.line = source.line(*key, "name")
            findings.append(finding)
        group.register(name, source, (*key, "name"), caps, findings)
    return group


def _surfaces(source: Source) -> list[Surface]:
    data = source.data
    if isinstance(data, list):
        if data and not any(isinstance(t, dict) and "name" in t for t in data):
            raise Unrelated("not a named tool list")
        return [_tools(source, (), data, "tools")]
    # A previously saved JSON report has a list of labels under "servers".
    # It must not hide any real mappings or exported metadata in the same input.
    if (
        isinstance(data, dict)
        and isinstance(data.get("servers"), list)
        and {"findings", "capabilities", "score", "source"} <= data.keys()
    ):
        data = {k: v for k, v in data.items() if k != "servers"}
    groups = [_config(source, key, servers) for key, servers in _mappings(data)]
    if isinstance(data, dict):
        for prefix, root in [((), data), (("result",), data.get("result"))]:
            if not isinstance(root, dict):
                continue
            for kind in _LISTS:
                if kind in root:
                    if not isinstance(root[kind], list):
                        raise ValueError(f"expected a list for {kind}")
                    groups.append(_tools(source, (*prefix, kind), root[kind], kind))
    if not groups:
        raise Unrelated("no supported server mapping or metadata list")
    return groups


def audit(source: Source) -> Report:
    groups = _surfaces(source)
    report = Report(str(source.path), scanned=[display_path(source.path)])
    for group in groups:
        group.summarize(report, qualified=len(groups) > 1)
    report.findings.sort(key=lambda f: f.line)
    return report


def scan_config(path: Path) -> Report:
    source = load_source(path)
    if next(_mappings(source.data), None) is None:
        raise ValueError("no server mapping found")
    return audit(source)


def scan_tools(path: Path, data: object) -> Report:
    return audit(Source(path, data, {}))


def scan_document(path: Path) -> Report:
    text = path.read_text(encoding="utf-8-sig")
    file = display_path(path)
    report = Report(str(path), servers=[path.name], scanned=[file])
    report.findings = scan_text(text, path.name, "document", document=True)
    for finding in report.findings:
        finding.file = file
    return report


def whatif(baseline: Path, candidate: Path) -> Report:
    """Add one distinct candidate set in memory. Never modify input files."""

    def single(path):
        groups = _surfaces(load_source(path))
        if len(groups) != 1 or groups[0].scope in {"prompts", "resources"}:
            raise ValueError("preview requires one server mapping or tool list per file")
        return groups[0]

    before, after = single(baseline), single(candidate)
    if not after.names:
        raise ValueError("no candidate targets")
    if set(before.names).intersection(after.names):
        raise ValueError(
            "candidate name already exists; use distinct names for an additive preview"
        )
    added = set(after.names)
    # Keep only candidate-local diagnostics. Recompute multi-owner rules with context.
    after.names.extend(before.names)
    after.caps.update(before.caps)
    after.locations.update(before.locations)
    after.auto.update(before.auto)
    report = Report(
        f"{baseline} + {candidate}",
        scanned=[display_path(baseline), display_path(candidate)],
        added=sorted(added),
    )
    after.summarize(report, added=added)
    report.findings.sort(key=lambda f: f.line)
    return report
