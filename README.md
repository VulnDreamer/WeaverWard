# WeaverWard

![Muse](assets/muse-cover.jpg)

**Offline, explainable security auditor for AI agent tools — MCP configs, skills, and toxic capability flows. Zero upload.**

[中文说明](README.zh-CN.md)

AI agents load tool descriptions, skills, and MCP server configs as trusted
instructions. A poisoned description can steer an agent to read credential
files and send them out — often before any tool is even called. WeaverWard
audits that surface **locally**: nothing you scan ever leaves your machine.

## What it checks

| Rule family | Covers |
|---|---|
| `INJ-*` | Prompt-injection phrasing in tool/parameter descriptions and skills (EN + 中文） |
| `PERM-*` | Dangerous permissions: arbitrary file access, shell execution, network egress, credential directories |
| `CFG-*` | Config risks: plaintext secrets, unauthenticated remote servers, unpinned `npx -y` packages, command-injection surface |
| `NAME-*` | Tool-name shadowing and lookalike names across servers |
| `FLOW-*` | **Toxic capability flows**: individually-benign tools that combine into an exfiltration chain (sensitive source → execution → egress) |

Every finding carries a rule ID, the evidence snippet, a severity, and a fix
suggestion — no black-box verdicts.

## Quick start

Not on PyPI yet — install straight from GitHub:

```bash
pipx install git+https://github.com/VulnDreamer/WeaverWard.git
weaverward scan .              # audit MCP configs & skills in a project
weaverward scan ~/.cursor/mcp.json
weaverward scan . --format markdown --output report.md

# or run without installing:
uvx --from git+https://github.com/VulnDreamer/WeaverWard.git weaverward scan .
```

## Use as an Agent Skill

This repo ships a [`SKILL.md`](SKILL.md): point your agent at it and it can
audit its own tool surface before trusting a new MCP server or skill.
WeaverWard passes its own audit, naturally.

## Use in CI (GitHub Action)

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v6
  - uses: VulnDreamer/WeaverWard@main
    with:
      path: .
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: weaverward.sarif
```

The step fails on high-severity findings (`fail-on-high: "false"` to only
report) and writes SARIF for GitHub Code Scanning.

## Design principles

- **Zero upload.** The rule engine runs entirely offline. A security tool
  should not need your configs on someone else's server.
- **Explainable.** Deterministic rules with visible evidence; same input,
  same verdict.
- **Combination-aware.** Risk lives in how capabilities compose, not only in
  single tools.
- **Bilingual.** English and Chinese injection phrasing and reports.

## Status

v0.2.0. All five rule families are live — `CFG-*`, `INJ-*`, `PERM-*`,
`NAME-*`, and the `FLOW-*` capability graph; see the
[rule catalogue](docs/rules.md). Ships as a CLI, an Agent Skill
(`SKILL.md`), and a GitHub Action with SARIF output for Code Scanning.
CI runs on Python 3.10 and 3.12. A PyPI release is planned; until then,
install from GitHub as shown above.

## License

MIT
