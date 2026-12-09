---
name: weaverward
description: Audit AI agent tools locally before trusting them. Use when the user adds an MCP server, installs a skill, or asks whether their agent setup is safe. Scans MCP configs, tool lists, and skill documents for injection phrasing, dangerous capabilities, name shadowing, and toxic capability combinations. Fully offline.
---

# WeaverWard — agent tool security audit

WeaverWard is a local, offline auditor. Nothing it scans leaves the
machine, and it never connects to or executes the servers it audits.

## When to use

- The user is about to add or has just added an MCP server or skill.
- The user asks "is this tool/skill safe?" or wants a security review of
  their agent configuration.
- Before enabling a third-party tool surface in a project.

## How to run

Install once (either tool works):

```bash
pipx install weaverward
# or, without installing:
uvx weaverward scan <path>
```

Scan targets, auto-detected by content:

```bash
weaverward scan .                        # whole project directory
weaverward scan ~/.cursor/mcp.json       # one MCP client config
weaverward scan tools-list.json          # a tools/list export
weaverward scan path/to/SKILL.md         # one skill document
weaverward scan . --format markdown --output report.md
weaverward scan . --format sarif --output report.sarif
```

Exit code is 1 when any high-severity finding exists, 0 otherwise,
2 when the target cannot be read.

## How to interpret

- `CFG-*` — configuration risks (plaintext secrets reported by key name,
  unpinned packages, shell launchers, unauthenticated remote servers).
- `INJ-*` — injection phrasing inside tool or parameter descriptions and
  skill text. Quote the evidence snippet to the user verbatim.
- `PERM-*` — individually dangerous capabilities (shell, sensitive-data
  access, deletion, file writing).
- `NAME-*` — duplicate or lookalike tool names that enable shadowing.
- `FLOW-*` — toxic combinations across the whole surface, e.g. sensitive
  access plus an outbound channel forming an exfiltration chain. These
  matter even when every single tool looks reasonable.

Report the score, then findings grouped by severity, each with its fix.
Recommend breaking FLOW chains by removing one side or scoping it down.
Ask the user before changing any of their configuration files.
