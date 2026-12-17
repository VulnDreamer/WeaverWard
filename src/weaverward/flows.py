"""Directed, agent-mediated capability paths with bounded witness generation."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from itertools import product
from math import prod

from .findings import CONFIDENCE, SEVERITY, Approval, Assessment, Chain, Finding, Step

_READ = ("read_sensitive", "read_files")
_OUT = ("send_message", "network_egress")
# The edge entering a reader models influence on the next call. Other edges
# need a destination capable of receiving a variable argument from the agent.
_FLOWS = (
    (
        "FLOW-001",
        "high",
        "sensitive access -> outbound channel",
        (("read_sensitive",), _OUT),
        ("transfer",),
        "Broker credentials outside the agent or restrict outbound destinations.",
    ),
    (
        "FLOW-002",
        "high",
        "file or sensitive access -> shell execution",
        (_READ, ("shell",)),
        ("command input",),
        "Isolate the shell from private files and network access.",
    ),
    (
        "FLOW-003",
        "medium",
        "read -> write or delete -> outbound channel",
        (_READ, ("write_files", "delete"), _OUT),
        ("mutation", "transfer"),
        "Separate reading, editing and external communication by role.",
    ),
    (
        "FLOW-004",
        "high",
        "untrusted content -> private read -> outbound channel",
        (("untrusted_input",), _READ, _OUT),
        ("influence", "transfer"),
        "Isolate untrusted content from private data and require approval for egress.",
    ),
)


@dataclass
class Target:
    capabilities: dict[str, Assessment]
    approval: Approval = Approval()
    server: str | None = None
    file: str = ""
    line: int = 1
    inputs: str = "unknown"


def _layer(targets: dict[str, Target], roles: tuple[str, ...], incoming: str) -> dict[str, Step]:
    nodes = {}
    for name, target in sorted(targets.items()):
        if target.approval.state == "blocked":
            continue
        if incoming and incoming != "influence" and target.inputs == "fixed":
            continue
        matches = [cap for cap in roles if cap in target.capabilities]
        if not matches:
            continue
        best = max(matches, key=lambda cap: CONFIDENCE[target.capabilities[cap].confidence])
        nodes[name] = Step(
            name,
            target.server,
            best,
            target.capabilities[best].confidence,
            target.approval,
            target.file,
            target.line,
        )
    return nodes


def _new_paths(stages: list[list[str]], added: set[str]) -> list[list[list[str]]]:
    """Partition by first new stage so every path is counted exactly once."""
    paths = []
    old_prefix = []
    for index, stage in enumerate(stages):
        new = [owner for owner in stage if owner in added]
        if new:
            paths.append([*old_prefix, new, *stages[index + 1 :]])
        old = [owner for owner in stage if owner not in added]
        if not old:
            break
        old_prefix.append(old)
    return paths


def _risk(base: str, states: set[str], confidence: str) -> tuple[str, str]:
    if states == {"manual"}:
        approval, severity = "manual", "low"
    elif "manual" in states:
        approval, severity = "gated", "medium"
    elif states == {"auto"}:
        approval, severity = "automatic", "critical" if base == "high" else "high"
    else:
        approval, severity = "partial" if "auto" in states else "unknown", base
    if confidence == "low":
        severity = "low" if base == "medium" or severity in {"low", "medium"} else "medium"
    return approval, severity


def _witness(groups: tuple[list[Step], ...]) -> tuple[list[Step], str]:
    """Prefer a cross-server witness when equally risky paths share a bucket."""
    steps = [next((s for s in group if s.server), group[0]) for group in groups]
    for i, group in enumerate(groups):
        other = next((s.server for j, s in enumerate(steps) if i != j and s.server), None)
        if other:
            cross = next((s for s in group if s.server and s.server != other), None)
            if cross:
                steps[i] = cross
                return steps, "cross-server"
    return steps, "same-server" if all(s.server for s in steps) else "unknown"


def _chains(paths, layers, edges, base) -> list[Chain]:
    # Collapse equivalent choices before traversing a layer. Only three confidence
    # levels and three active approval states exist, regardless of inventory size.
    buckets: dict[tuple[str, str], Chain] = {}
    for path in paths:
        stages = []
        for owners, layer in zip(path, layers, strict=True):
            groups = defaultdict(list)
            for name in owners:
                step = layer[name]
                groups[step.confidence, step.approval.state].append(step)
            stages.append(groups.values())
        for selection in product(*stages):
            confidence = min((group[0].confidence for group in selection), key=CONFIDENCE.get)
            approval, severity = _risk(base, {g[0].approval.state for g in selection}, confidence)
            count = prod(map(len, selection))
            key = confidence, approval
            existing = buckets.get(key)
            if existing:
                existing.count += count
                if existing.boundary == "cross-server":
                    continue
            steps, boundary = _witness(selection)
            if not existing or boundary == "cross-server":
                buckets[key] = Chain(
                    steps,
                    list(edges),
                    boundary,
                    approval,
                    confidence,
                    severity,
                    existing.count if existing else count,
                )
    return sorted(
        buckets.values(),
        key=lambda c: (
            -SEVERITY[c.severity],
            -CONFIDENCE[c.confidence],
            c.boundary != "cross-server",
            c.approval,
            tuple(step.owner for step in c.steps),
        ),
    )


def _review_gate(paths: list[list[list[str]]], targets: dict[str, Target]) -> list[str]:
    """Smallest single-stage review set covering every fully automatic path."""
    candidates = [set() for _ in paths[0]]
    for path in paths:
        automatic = [
            {name for name in stage if targets[name].approval.state == "auto"} for stage in path
        ]
        if all(automatic):
            for owners, stage in zip(candidates, automatic, strict=True):
                owners.update(stage)
    # Prefer the outgoing stage on ties. This never edits a policy.
    return sorted(min(reversed(candidates), key=len))


def analyze_flows(targets: dict[str, Target], added: set[str] | None = None) -> list[Finding]:
    findings = []
    for rule, base, title, roles, edges, fix in _FLOWS:
        layers = [
            _layer(targets, role, edge) for role, edge in zip(roles, ("", *edges), strict=True)
        ]
        if not all(layers):
            continue
        stages = [list(layer) for layer in layers]
        paths = [stages] if added is None else _new_paths(stages, added)
        if not paths:
            continue
        chains = _chains(paths, layers, edges, base)
        top = chains[0]
        participants = sorted({owner for path in paths for stage in path for owner in stage})
        evidence = " -> ".join(step.owner for step in top.steps)
        auto = sorted({s.owner for s in top.steps if s.approval.reason == "autoApprove=true"})
        if auto:
            evidence += " (autoApprove=true: " + ", ".join(auto) + ")"
        anchor = next(s for s in reversed(top.steps) if added is None or s.owner in added)
        findings.append(
            Finding(
                rule,
                top.severity,
                ", ".join(participants),
                f"possible flow: {title}",
                fix,
                "capability graph",
                evidence,
                file=anchor.file,
                line=anchor.line,
                owners=tuple(participants),
                paths=paths,
                chains=chains,
                review_gate=_review_gate(paths, targets),
                confidence=top.confidence,
            )
        )
    return findings


def flow_findings(
    capabilities: dict[str, set[str]], *, added: set[str] | None = None
) -> list[Finding]:
    """Compatibility entry point for callers that supply only capability sets."""
    return analyze_flows(
        {
            name: Target({cap: Assessment("medium", ("provided",)) for cap in caps})
            for name, caps in capabilities.items()
        },
        added,
    )
