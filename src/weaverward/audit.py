"""Audit one declared tool surface at a time. No execution or discovery of hosts."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .approvals import MAPPINGS, Policy, decide, policy_source
from .capabilities import assess, data_input, identity
from .findings import CONFIDENCE, Approval, Finding, Report
from .flows import Target, analyze_flows
from .inputs import Key, Source, display_path, load_source
from .rules_cfg import check_server, server_capabilities
from .rules_inj import scan_text
from .rules_perm import name_findings, perm_findings

_LISTS = ("tools", "prompts", "resources")


class Unrelated(ValueError):
    """Well-formed data without a supported agent surface."""


@dataclass
class Surface:
    scope: str
    names: list[str] = field(default_factory=list)
    targets: dict[str, Target] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def register(self, name, target, findings, texts=()):
        self.names.append(name)
        if name in self.targets:
            other = self.targets[name]
            for cap, detail in other.capabilities.items():
                if (
                    cap not in target.capabilities
                    or CONFIDENCE[detail.confidence]
                    > CONFIDENCE[target.capabilities[cap].confidence]
                ):
                    target.capabilities[cap] = detail
            if other.inputs != target.inputs:
                target.inputs = "unknown"
        self.targets[name] = target
        if target.approval.state != "blocked":
            findings.extend(perm_findings(name, target.capabilities, list(texts)))
            dangerous = [
                cap
                for cap in ("shell", "read_sensitive", "delete", "write_files")
                if cap in target.capabilities and target.capabilities[cap].confidence != "low"
            ]
            if dangerous and target.approval.state == "auto":
                findings.append(
                    Finding(
                        "APP-001",
                        "high",
                        name,
                        "configured auto-approval for a sensitive operation",
                        "Require confirmation for the sensitive tool or narrow the allowed tool list.",
                        "approval settings",
                        ", ".join(dangerous),
                        file=target.approval.file,
                        line=target.approval.line,
                    )
                )
        for finding in findings:
            if not finding.file:
                finding.file = target.file
                if finding.rule.startswith(("PERM-", "APP-")):
                    finding.line = target.line
            finding.scope = self.scope
        self.findings.extend(findings)

    def summarize(self, report: Report, *, added: set[str] | None = None, qualified=False):
        for name, target in sorted(self.targets.items()):
            label = f"{self.scope}::{name}" if qualified else name
            report.servers.append(label)
            report.capabilities[label] = sorted(target.capabilities)
            report.capability_details[label] = target.capabilities
            report.approvals[label] = target.approval
            if target.inputs == "fixed":
                report.fixed_inputs.append(label)
        report.findings.extend(self.findings)
        for finding in name_findings(self.names):
            owners = finding.owners or (finding.server,)
            anchor = next((n for n in owners if added is None or n in added), None)
            if anchor is not None:
                finding.file = self.targets[anchor].file
                finding.line = self.targets[anchor].line
                finding.scope = self.scope
                report.findings.append(finding)
        for finding in analyze_flows(self.targets, added):
            finding.scope = self.scope
            report.findings.append(finding)


def _mappings(data: object) -> Iterator[tuple[Key, dict]]:
    if not isinstance(data, dict):
        return
    for key in MAPPINGS:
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


def _config(source: Source, prefix: Key, servers: dict, policy: Policy | None) -> Surface:
    group = Surface("/".join(str(k) for k in prefix))
    for name, cfg in servers.items():
        if not name or not isinstance(cfg, dict):
            raise ValueError("invalid MCP server entry")
        key = (*prefix, name)

        def line(*tail, key=key):
            return source.line(*key, *tail)

        findings = check_server(name, cfg, line=line)
        approval = Policy(source, prefix).resolve(name, None)
        if policy:
            approval = decide(approval, policy.resolve(name, None))
        target = Target(
            server_capabilities(name, cfg),
            approval,
            name,
            display_path(source.path),
            line("command") if "command" in cfg else line(),
        )
        group.register(name, target, findings)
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


def _tools(source: Source, prefix: Key, items: list, kind: str, policy: Policy | None) -> Surface:
    group = Surface(kind)
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError(f"invalid {kind} entry at index {i}")
        root = source.data if isinstance(source.data, dict) else {}
        server, local = identity(item, root) if kind == "tools" else (None, item["name"])
        name = f"mcp__{server}__{local}" if server else local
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
        caps = assess(local, texts, item=item) if kind == "tools" else {}
        schema = item.get("inputSchema", item.get("input_schema"))
        approval = policy.resolve(server, local) if policy and kind == "tools" else Approval()
        target = Target(
            caps,
            approval,
            server,
            display_path(source.path),
            source.line(*key, "name"),
            data_input(schema),
        )
        annotations = item.get("annotations")
        if (
            isinstance(annotations, dict)
            and annotations.get("readOnlyHint") is True
            and any(
                cap in caps and caps[cap].confidence != "low" for cap in ("write_files", "delete")
            )
        ):
            findings.append(
                Finding(
                    "PERM-006",
                    "medium",
                    name,
                    "readOnlyHint conflicts with a mutation signal",
                    "Verify the implementation before relying on the read-only hint.",
                    "annotations.readOnlyHint",
                    line=source.line(*key, "annotations", "readOnlyHint"),
                )
            )
        group.register(name, target, findings, texts if kind == "tools" else ())
    return group


def _surfaces(source: Source, policy: Policy | None = None) -> list[Surface]:
    data = source.data
    if isinstance(data, list):
        if data and not any(isinstance(t, dict) and "name" in t for t in data):
            raise Unrelated("not a named tool list")
        return [_tools(source, (), data, "tools", policy)]
    # A previously saved JSON report has a list of labels under "servers".
    # It must not hide any real mappings or exported metadata in the same input.
    if (
        isinstance(data, dict)
        and isinstance(data.get("servers"), list)
        and {"findings", "capabilities", "score", "source"} <= data.keys()
    ):
        data = {k: v for k, v in data.items() if k != "servers"}
    groups = [_config(source, key, servers, policy) for key, servers in _mappings(data)]
    if isinstance(data, dict):
        for prefix, root in [((), data), (("result",), data.get("result"))]:
            if not isinstance(root, dict):
                continue
            for kind in _LISTS:
                if kind in root:
                    if not isinstance(root[kind], list):
                        raise ValueError(f"expected a list for {kind}")
                    groups.append(_tools(source, (*prefix, kind), root[kind], kind, policy))
    if not groups:
        raise Unrelated("no supported server mapping or metadata list")
    return groups


def audit(source: Source, *, policy: Path | Source | None = None) -> Report:
    settings = policy_source(policy)
    groups = _surfaces(source, Policy(settings) if settings else None)
    if policy and (len(groups) != 1 or groups[0].scope in {"prompts", "resources"}):
        raise ValueError("--policy requires one server mapping or tool list")
    report = Report(str(source.path), scanned=[display_path(source.path)])
    report.policy = display_path(settings.path) if settings else ""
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


def whatif(baseline: Path, candidate: Path, *, policy: Path | None = None) -> Report:
    """Add one distinct candidate set in memory. Never modify input files."""

    settings = policy_source(policy)

    def single(path):
        groups = _surfaces(load_source(path), Policy(settings) if settings else None)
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
    after.targets.update(before.targets)
    report = Report(
        f"{baseline} + {candidate}",
        scanned=[display_path(baseline), display_path(candidate)],
        added=sorted(added),
        policy=display_path(policy) if policy else "",
    )
    after.summarize(report, added=added)
    report.findings.sort(key=lambda f: f.line)
    return report
