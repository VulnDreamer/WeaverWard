"""Shared finding/report types for all WeaverWard rule families."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low
    server: str  # server, tool, or file the finding belongs to
    message: str
    fix: str
    location: str = ""  # e.g. "tool description", "parameter 'note'", "line 12"
    evidence: str = ""  # short matched snippet; never a secret value


@dataclass
class Report:
    source: str
    servers: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    capabilities: dict[str, list[str]] = field(default_factory=dict)
