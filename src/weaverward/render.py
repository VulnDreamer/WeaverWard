"""Render all formats from the same report. Keep untrusted names inert in output."""

from __future__ import annotations

import html
import json
import re
import unicodedata
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .findings import Chain, Report

_PENALTY = {"critical": 40, "high": 25, "medium": 10, "low": 3}
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_HOME = "https://github.com/VulnDreamer/WeaverWard"


def score(report: Report) -> int | None:
    if not report.complete:
        return None
    penalties = {}
    for f in report.findings:
        key = (f.file, f.scope, f.rule, f.server)
        penalties[key] = max(_PENALTY[f.severity], penalties.get(key, 0))
    return max(0, 100 - sum(penalties.values()))


def _counts(report: Report) -> dict:
    counts = Counter(f.severity for f in report.findings)
    return {severity: counts[severity] for severity in _PENALTY}


def render_json(report: Report) -> str:
    return json.dumps(
        {
            **asdict(report),
            "complete": report.complete,
            "counts": _counts(report),
            "score": score(report),
        },
        indent=2,
    )


def visible(text: str) -> str:
    return "".join(
        f"\\u{ord(c):04x}" if unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else c
        for c in text
    )


def _human(report: Report, markdown: bool) -> str:
    def show(text: str) -> str:
        text = visible(text)
        if markdown:
            return re.sub(r"([\\\x60*_\[\]{}()!#|~])", r"\\\1", html.escape(text))
        return text

    result = score(report)
    heading, bullet = ("# ", "- ") if markdown else ("", "")
    lines = [
        heading + ("WeaverWard preview" if report.added else "WeaverWard scan"),
        "",
        bullet + f"source: {show(report.source)}",
        bullet + f"targets: {len(report.servers)}",
        bullet + f"coverage: {len(report.scanned)} scanned, {len(report.skipped)} skipped, "
        f"{len(report.excluded)} excluded, {report.unrelated} unrelated",
        bullet
        + ("score: unavailable (incomplete scan)" if result is None else f"score: {result}/100"),
        bullet + "findings: " + ", ".join(f"{v} {k}" for k, v in _counts(report).items()),
    ]
    if report.added:
        lines.append(bullet + "added: " + ", ".join(map(show, report.added)))
    if not report.scanned:
        lines.append(bullet + "No supported inputs audited.")
    for skip in report.skipped:
        lines.append(bullet + f"skipped: {show(skip['file'])} ({show(skip['reason'])})")
    if report.excluded:
        lines.append(bullet + "excluded: " + ", ".join(map(show, report.excluded)))
    if report.policy:
        lines.append(bullet + "policy: " + show(report.policy))
    if report.fixed_inputs:
        lines.append(
            bullet
            + "fixed inputs (excluded as variable destinations): "
            + show(", ".join(report.fixed_inputs))
        )
    if report.capabilities:
        lines.extend(["", "## Capabilities" if markdown else "capabilities:", ""])
        for owner, caps in sorted(report.capabilities.items()):
            approval = report.approvals.get(owner)
            info = report.capability_details.get(owner, {})
            items = [
                f"{cap} [{info[cap].confidence} via {', '.join(info[cap].evidence)}]"
                if cap in info
                else cap
                for cap in caps
            ]
            label = f"{owner}: {', '.join(items) or 'none inferred'}"
            if approval:
                label += f" | approval: {approval.state} ({approval.reason})"
                if approval.file:
                    label += f" at {approval.file}:{approval.line}"
            lines.append((bullet or "  ") + show(label))
    if not report.findings and report.complete:
        lines.extend(["", "No new findings." if report.added else "No findings."])
    for f in report.findings:
        title = f"[{f.severity.upper()}] {f.rule} {show(f.server)}"
        where = f"{show(f.file)}:{f.line}"
        if f.scope:
            where += f" ({show(f.scope)})"
        lines.extend(
            ["", ("## " if markdown else "") + title, "", bullet + where + " — " + show(f.message)]
        )
        if f.confidence:
            lines.append((bullet or "  ") + "confidence: " + f.confidence)
        for chain in f.chains:
            trace = _trace(chain)
            lines.append((bullet or "  ") + show(trace))
        if f.review_gate:
            lines.append(
                (bullet or "  ")
                + "gate all automatic paths by prompting for: "
                + show(", ".join(f.review_gate))
            )
        if f.evidence and not f.chains:
            lines.append((bullet or "  ") + "evidence: " + show(f.evidence))
        lines.append((bullet or "  ") + "fix: " + show(f.fix))
    return "\n".join(lines)


def render_text(report: Report) -> str:
    return _human(report, False)


def render_markdown(report: Report) -> str:
    return _human(report, True)


def _uri(file: str) -> str:
    path = Path(file)
    if path.is_absolute():
        return path.as_uri()
    return quote(path.as_posix(), safe="/")


def _trace(chain: Chain) -> str:
    first = chain.steps[0]
    path = f"{first.owner} [{first.approval.state}]"
    for edge, step in zip(chain.edges, chain.steps[1:], strict=True):
        path += f" -({edge})-> {step.owner} [{step.approval.state}]"
    return (
        f"{chain.severity} / {chain.approval} / {chain.confidence} confidence "
        f"({chain.count} {'path' if chain.count == 1 else 'paths'}, example {chain.boundary}): {path}"
    )


def _code_flow(chain: Chain) -> dict:
    locations = []
    for index, step in enumerate(chain.steps):
        action = "source" if not index else chain.edges[index - 1]
        label = (
            f"{action}: {step.owner} ({step.capability}, {step.confidence}, {step.approval.state})"
        )
        locations.append(
            {
                "executionOrder": index + 1,
                "location": {
                    "message": {"text": visible(label)},
                    "physicalLocation": {
                        "artifactLocation": {"uri": _uri(step.file)},
                        "region": {"startLine": step.line},
                    },
                },
            }
        )
    return {"message": {"text": visible(_trace(chain))}, "threadFlows": [{"locations": locations}]}


def render_sarif(report: Report) -> str:
    """Generate SARIF 2.1.0 including coverage diagnostics for incomplete scans."""
    rules = {}
    results = []
    for f in report.findings:
        level = _LEVEL[f.severity]
        rules.setdefault(
            f.rule,
            {
                "id": f.rule,
                "name": f.rule.replace("-", ""),
                "shortDescription": {"text": f"{f.rule} finding"},
                "fullDescription": {"text": f.fix},
                "helpUri": f"{_HOME}/blob/main/docs/rules.md#{f.rule.split('-')[0].lower()}",
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "agent-tools"]},
            },
        )
        message = f"[{f.server}] {f.message}"
        if f.evidence:
            message += f" Evidence: {f.evidence}"
        results.append(
            {
                "ruleId": f.rule,
                "level": level,
                "message": {"text": visible(f"{message} Fix: {f.fix}")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _uri(f.file or report.source)},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )
        results[-1]["properties"] = {"severity": f.severity, "confidence": f.confidence}
        if f.chains:
            results[-1]["codeFlows"] = [_code_flow(chain) for chain in f.chains]
            results[-1]["properties"]["approval"] = f.chains[0].approval
            results[-1]["properties"]["reviewGate"] = f.review_gate
    notes = [
        {"level": "warning", "message": {"text": visible(f"Skipped {s['file']}: {s['reason']}")}}
        for s in report.skipped
    ]
    if not report.scanned:
        notes.append({"level": "warning", "message": {"text": "No supported inputs audited."}})
    run = {
        "tool": {
            "driver": {
                "name": "WeaverWard",
                "version": __version__,
                "informationUri": _HOME,
                "rules": list(rules.values()),
            }
        },
        "invocations": [
            {"executionSuccessful": report.complete, "toolExecutionNotifications": notes}
        ],
        "properties": {
            "scanned": report.scanned,
            "excluded": report.excluded,
            "unrelated": report.unrelated,
            "added": report.added,
            "policy": report.policy,
            "fixedInputs": report.fixed_inputs,
            "approvals": {k: asdict(v) for k, v in report.approvals.items()},
            "capabilityDetails": {
                name: {cap: asdict(a) for cap, a in details.items()}
                for name, details in report.capability_details.items()
            },
        },
        "results": results,
    }
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        },
        indent=2,
    )
