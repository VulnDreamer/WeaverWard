"""Shared report types. File paths use forward slashes on every platform."""

from __future__ import annotations

from dataclasses import dataclass, field

CONFIDENCE = {"low": 1, "medium": 2, "high": 3}
SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Assessment:
    confidence: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Approval:
    state: str = "unknown"
    reason: str = "no matching policy"
    file: str = ""
    line: int = 0


@dataclass(frozen=True)
class Step:
    owner: str
    server: str | None
    capability: str
    confidence: str
    approval: Approval
    file: str
    line: int


@dataclass
class Chain:
    steps: list[Step]
    edges: list[str]
    boundary: str
    approval: str
    confidence: str
    severity: str
    count: int = 1


@dataclass
class Finding:
    rule: str
    severity: str
    server: str
    message: str
    fix: str
    location: str = ""
    evidence: str = ""
    file: str = ""
    line: int = 1
    scope: str = ""
    confidence: str = ""
    chains: list[Chain] = field(default_factory=list)
    review_gate: list[str] = field(default_factory=list)
    owners: tuple[str, ...] = ()  # participants in multi-owner findings
    paths: list[list[list[str]]] = field(default_factory=list)  # alternatives -> stages -> owners


@dataclass
class Report:
    source: str
    servers: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    capabilities: dict[str, list[str]] = field(default_factory=dict)
    scanned: list[str] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    unrelated: int = 0
    # For whatif, only these owners are new. Existing owners provide context.
    added: list[str] = field(default_factory=list)
    capability_details: dict[str, dict[str, Assessment]] = field(default_factory=dict)
    approvals: dict[str, Approval] = field(default_factory=dict)
    policy: str = ""
    fixed_inputs: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return bool(self.scanned) and not self.skipped
