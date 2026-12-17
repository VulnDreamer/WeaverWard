"""Shared report types. File paths use forward slashes on every platform."""

from __future__ import annotations

from dataclasses import dataclass, field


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

    @property
    def complete(self) -> bool:
        return bool(self.scanned) and not self.skipped
