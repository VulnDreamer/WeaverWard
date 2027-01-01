# WeaverWard

**English** · [简体中文](README.zh-CN.md) · [v0.5.0](https://github.com/VulnDreamer/WeaverWard/releases/tag/v0.5.0) · [PyPI](https://pypi.org/project/weaverward/0.5.0/) · [npm](https://www.npmjs.com/package/weaverward) · [MIT](LICENSE)

Before adding an MCP tool, check what it can read, where it can send data and which steps require approval. WeaverWard analyzes selected configurations, tool inventories and agent instructions locally. Audits make no network requests, launch no MCP servers and leave configuration files untouched.

[Windows x64 ZIP](https://github.com/VulnDreamer/WeaverWard/releases/download/v0.5.0/WeaverWard-0.5.0-windows-x64.zip) · [SHA-256](https://github.com/VulnDreamer/WeaverWard/releases/download/v0.5.0/WeaverWard-0.5.0-windows-x64.zip.sha256) · [Rule catalogue](docs/rules.md) · [Agent Skill](SKILL.md)

## Open the dashboard

**Windows** users can extract the archive and run the unsigned `WeaverWard.exe`. The browser connects to a local loopback address. Close the console to stop the server.

**Python 3.10+**

```bash
python -m pip install weaverward==0.5.0
weaverward dashboard
```

**npm** uses a matching Python installation of WeaverWard or fetches it through `uvx` or `pipx`. The first download requires a network connection.

```bash
npx weaverward@0.5.0 dashboard
```

## Try the built-in approval example

Switch between **Before** and **After**, then select `send_message` to inspect the policy evidence. Both snapshots describe the same three steps — reading email, reading a file and sending a message.

| Approval policy | Path severity | Demo score |
| --- | --- | --- |
| All three steps run automatically | Critical | 60 / 100 |
| Sending requires manual approval | Medium | 90 / 100 |

![Tool permission paths and policy evidence](https://raw.githubusercontent.com/VulnDreamer/WeaverWard/v0.5.0/docs/dashboard.png)

The score reflects static rules. It cannot prove that data moved or that a client enforces a prompt. Simulate manual review for an eligible tool, then exit the simulation to return to the original comparison.

### Compare your own configurations

- Supply one MCP server mapping or inventory per side in JSON, JSONC or TOML. Each accepts up to 300 entries, with a combined request limit of 2 MB. Optional policy files accept JSON or JSONC.
- A blank second inventory reuses the first. A blank second policy means no external policy. The dashboard compares complete snapshots. The CLI command `whatif` evaluates additions to an inventory.
- History stores up to 30 manually saved timestamps, scores and counts in `~/.weaverward/reviews.json`. Demos and simulations are excluded. Review tool names before sharing offline HTML reports or JSON summaries.

## Preview an installation from the CLI

Run the commands below from the repository root. If you installed a package, download the [baseline](examples/benign-tools.json) and [candidate](examples/candidate-tools.json) and adjust their paths.

```bash
weaverward scan examples/candidate-tools.json
weaverward whatif examples/benign-tools.json examples/candidate-tools.json
```

The candidate can fetch web pages. On its own it produces no findings. The
existing tools can search files and read a credential vault. Adding the candidate
introduces two possible paths, so the second command exits with status 1.

```text
FLOW-001  vault_lookup -> fetch_page
FLOW-004  fetch_page -> search_files | vault_lookup -> fetch_page
```

Here `|` separates alternatives at one stage. Review whether the reader needs
access to private files and whether the fetcher can reach arbitrary destinations.
The analysis infers possible paths from metadata. It cannot establish which calls
occurred, whether data moved, or which approvals a client will enforce.

`whatif BASELINE CANDIDATE` accepts one server mapping or one tool list per file.
It reports candidate findings and new combinations, even if an older path triggered
the same rule. Names must be disjoint. Neither input is changed. The preview score
covers the additions only.

## Review approval settings

Use an exported inventory and a separate client settings file. The example
compares the same tools before and after an explicit confirmation rule.

```bash
weaverward scan examples/review-tools.json
weaverward scan examples/review-tools.json --policy examples/review-policy.json
```

The first scan reports a high-severity path from incoming email through a file
reader to an outbound message. The second identifies the manual confirmation
on the last step and rates that path medium. If all three calls are explicitly
approved, it becomes critical. The scanner recommends a set of tools to gate
all fully automatic paths for that rule. It never edits the policy.

Each capability has a confidence level and a list of supporting signals.
Each path has a separate severity, which also considers approval settings.
JSON keeps `capabilities` and `paths` and adds `capability_details`, `approvals`,
`chains` and `review_gate`. SARIF includes ordered `codeFlows`.

Use `mcp__server__tool` names, or provide a `server` string on the export or
each tool. Apply `--policy` to one scope or a `whatif` comparison. The scanner
does not search home directories for settings. See the [policy rules](docs/rules.md#app)
for supported fields and precedence. An approval is a static inference. Global
toggles, reviewer decisions and runtime enforcement may differ.

## Scan a project

```bash
weaverward scan .
weaverward scan . --strict --no-ignore --fail-on medium --sarif-output audit.sarif
weaverward scan . --exclude 'fixtures/*' --format markdown --output report.md
weaverward scan ~/.cursor/mcp.json --format json
```

| Input | What the scanner reads |
|---|---|
| Client settings | JSON, JSONC and BOM-prefixed files with `mcpServers`, `servers`, `context_servers`, `mcp_servers` or `projects.*.mcpServers`. Codex `config.toml` is also recognized. |
| MCP exports | Named tool arrays, `tools`, `resources` and `prompts` lists, including JSON-RPC `result` wrappers and nested schemas. |
| Instructions | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, Copilot instruction files, Cursor rules, `.clinerules`, `.windsurfrules` and agent Markdown. Pass other Markdown or text files directly. |

Directory scans keep files and project mappings separate. Use `whatif` to combine
two surfaces deliberately. Findings carry file and line information. For SARIF,
run from the repository root. TOML locations are best effort for inline tables and
multiline values.

WeaverWard skips dependency, build and VCS directories. Add one case-sensitive
glob per line to `.weaverwardignore` at the scan root, or repeat `--exclude`.
A slash selects a root-relative path, other patterns match basenames. `*` can
span slashes. Blank lines and lines starting with `#` are ignored. Direct file
scans bypass exclusions. Use `--no-ignore` when reviewing untrusted changes.
This repository excludes five intentional risk fixtures during its root scan.
Run `weaverward scan examples` to include them.

### Coverage and exit codes

Reports distinguish scanned files, exclusions, unrelated data and skipped inputs.
An incomplete scan has no score. Review skipped paths even when using the default
exit policy. JSON includes `complete`, `counts` and structured FLOW `paths`.
Text, Markdown, JSON and SARIF are available on both commands. `--sarif-output`
writes an additional report from the same scan.

| Exit | Meaning |
|---|---|
| 0 | No finding meets the selected threshold. |
| 1 | At least one finding meets `--fail-on critical`, `high` (default), `medium` or `low`. |
| 2 | Input, output or usage error. With `scan --strict`, skipped inputs or zero scanned files also return 2. |

`--fail-on never` disables exit 1. It preserves errors. Injection checks recognize
English and Chinese phrasing. Explanations and fixes are in English. Review
reports before sharing them, as they contain names, paths and matched text.

## GitHub Action

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
  - uses: VulnDreamer/WeaverWard@6aeb7ecceeda606f77c253753028dcc70d053efc184241c82c39d01e4027008d # v0.5.0
    with:
      path: tools.json
      policy: settings.json
      strict: "true"
      no-ignore: "true"
      sarif-file: weaverward.sarif
```

Set `path` to a file or project directory that exists in your repository.
Omit `policy` for a directory or a standalone scan. Pin
WeaverWard to a reviewed commit for production workflows. The Action writes SARIF
locally by default. Use `sarif-file: ""` to disable it or `fail-on-high: "false"`
to report findings without failing the step. Uploading SARIF to Code Scanning
requires a separate, explicit workflow step.

## Development

```bash
python -m pip install -e . pytest ruff
python -m pytest -q
ruff check src tests
```

Run `weaverward dashboard --no-browser` to print the local URL without opening a browser. Press Ctrl + C to stop the server.
