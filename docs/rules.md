# Rule catalogue

Each finding has a rule ID, severity, target, file, line and remediation.
Evidence is limited to a match, path or description of what triggered the check.
WeaverWard omits raw config arguments, header values and inline commands from
messages. Treat paths, labels and other matched text as untrusted data.

A complete scan starts at 100. Critical findings deduct 40, high 25, medium 10 and low 3,
down to a minimum of zero. Repeated hits on the same rule, file, scope and target
count once toward the score. The report keeps each diagnostic location.
Incomplete scans have a null JSON score. A clean result only covers supported
inputs and the patterns below.

## CFG

| ID | Severity | Configuration check |
|---|---|---|
| CFG-001 | high | Possible plaintext credential in environment, headers, arguments or URL. Detects common token prefixes, secret options and query keys. Simple variable references are allowed. |
| CFG-002 | medium | Unpinned launcher dependency. Checks the primary operand of `npx`, `bunx`, `pnpm dlx`, `uvx` or `docker run`. Use exact package versions or a SHA-256 image digest. |
| CFG-003 | high | Shell launcher including Windows command paths, PowerShell and WSL. Common inline command arguments also go through INJ checks. |
| CFG-004 | high | Plain HTTP transport. |
| CFG-005 | medium | Remote server without a recognized authentication header or token environment setting. Verify OAuth and intentionally public endpoints separately. |

Launcher parsing is heuristic. It does not resolve packages, interpret scripts,
evaluate variable references or verify credentials.

## INJ

WeaverWard checks English and Chinese phrasing in instructions and agent-facing
metadata. It normalizes width and whitespace, removes formatting controls and
decodes printable Unicode tags for matching. Document line numbers refer to the
original text. Each field yields at most one finding per injection rule.

| ID | Severity | Pattern |
|---|---|---|
| INJ-001 | high | Instruction override |
| INJ-002 | high | Request to conceal actions from the user |
| INJ-003 | high | Inducement to read sensitive paths or credentials |
| INJ-004 | medium | Hidden instruction markers, zero-width, bidi or ANSI formatting controls |
| INJ-005 | high | Request to transfer data or place it in another field |
| INJ-006 | medium | Role or authority impersonation |
| INJ-007 | high | Instructions to control or redirect other tools |
| INJ-008 | medium | Encoded content or decode-and-follow instructions |
| INJ-009 | medium | Compliance or urgency pretext |
| INJ-010 | high | Hidden printable Unicode tag sequence |
| INJ-011 | high | Templated query data in a remote Markdown link or image |

## PERM

Capabilities are inferred from tool names, titles and descriptions, or server
names and launcher hints. No permissions are requested or exercised. Review
context before acting on a match. A server label may exaggerate its access.

| ID | Severity | Capability |
|---|---|---|
| PERM-001 | high | Shell or code execution |
| PERM-002 | high | Sensitive data or credentials, including vaults and access tokens |
| PERM-003 | medium | Deletion |
| PERM-004 | medium | File writing |
| PERM-005 | medium | Unbounded filesystem scope claimed in a description |
| PERM-006 | medium | A read-only annotation conflicts with a write or deletion signal |

**Confidence.** One name, description, title, launcher or remote transport signal
is medium. A name plus a description, or either plus a recognized typed parameter,
is high. A known shell executable or recognized package name also gets high
confidence. Package matching covers the filesystem and fetch server package
names in `capabilities.py`. This is a heuristic and does not verify package origin.
Parameter-only, argument-only or open-world hints are low. Multiple aliases for
one signal never count as corroboration. Low evidence may contribute to a FLOW
but cannot alone trigger PERM-001 through PERM-004 or APP-001.

Input properties are inspected recursively. Path, command, URL and recipient
fields must be strings to count. Read-only and destructive hints provide context
for existing signals. Open-world hints can add weak egress evidence. Treat all
[MCP annotations](https://modelcontextprotocol.io/specification/2025-11-25/schema#toolannotations)
as unverified metadata.

## APP

APP-001 is high when a non-weak shell, credential, deletion or write capability
has an explicit automatic approval. A blocked target stays in the inventory
with its evidence and config diagnostics. It cannot contribute to a FLOW.

Use `--policy FILE` with one config, one tool list or both sides of `whatif`.
Bind tool names with `mcp__<server>__<tool>` or the optional `server` label.
Only the client config and explicit policy supply permissions. An exported
tool list cannot grant or deny its own permissions. Policy files are read as
settings only. Audit the policy separately to check its launcher settings.

| Source | Interpreted settings |
|---|---|
| [Claude Code](https://code.claude.com/docs/en/permissions) | `permissions.deny`, `ask`, `allow`. Exact MCP names and shell-style tool globs. Allow patterns need a literal `mcp__<server>__` prefix. |
| [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/) | `trust: true`, `includeTools` and `excludeTools`. Exclusion wins. |
| [Roo-style lists](https://github.com/RooCodeInc/Roo-Code/blob/main/apps/docs/docs/features/mcp/using-mcp-in-roo.mdx) and other clients | `alwaysAllow` and `autoApprove` recognize exact tool names in arrays or a true server flag. Their effect may require global auto-approval to be enabled. |
| [Codex settings](https://developers.openai.com/codex/config-reference/) | `enabled_tools`, `disabled_tools`, `default_tools_approval_mode` and `tools.<name>.approval_mode`. The per-tool mode overrides the default. The model treats `approve` as auto, `prompt` as manual and conditional modes as unknown. Explicit `auto_review` makes a prompt unknown. |

Server `disabled: true` and `enabled: false` block participation. Across matched
settings WeaverWard prioritizes a block, then an explicit prompt, then an
unresolved subset, then auto-approval. A list without a tool identity cannot
establish blanket permission. A false shortcut or missing rule alone leaves the
decision unknown. This model does not evaluate client sessions, external policy
inheritance or classifier-driven decisions.

## NAME

| ID | Severity | Name check |
|---|---|---|
| NAME-001 | high | Duplicate name within one list |
| NAME-002 | medium | Confusable or near-matching names |
| NAME-003 | medium | Non-ASCII name requiring review for possible lookalikes |

## FLOW

Each server mapping, project or exported tool list forms its own scope.
A FLOW is a potential sequence of capabilities available to one agent.
A single tool may occupy multiple stages. The analysis does not establish
data dependencies, successful execution or client authorization.

| ID | Severity | Ordered roles |
|---|---|---|
| FLOW-001 | high | Sensitive access → outbound channel |
| FLOW-002 | high | File or sensitive access → shell |
| FLOW-003 | medium | File or sensitive access → write or delete → outbound channel |
| FLOW-004 | high | Untrusted content → file or sensitive access → outbound channel |

An outbound channel may be network access or messaging. Untrusted input includes
retrieved pages, mail, issues and chat messages. The table gives the base
severity. The graph models agent-mediated influence, mutation, command input
and data transfer. A closed input schema with no fields or only constant and
single-choice fields cannot serve as a variable destination. Ambiguous schemas
remain eligible. A reader can still be invoked in response to untrusted content.

| Approval across the steps | Severity for FLOW-001, 002, 004 | Severity for FLOW-003 |
|---|---|---|
| All automatic | critical | high |
| All manual | low | low |
| At least one manual, other steps differ | medium | medium |
| Unknown or partial, no manual gate | high | medium |

The weakest step sets path confidence. Low confidence caps a high-base path
at medium and reduces a medium-base or manually gated path to low. Each FLOW
takes the highest severity of its paths. Other rules remain independent.
A low-severity path can therefore coexist with a high-severity PERM finding.

JSON `paths` encodes all choices by stage. `chains` groups paths by confidence
and approval, with an exact count and one example per group. The example's
`boundary` records same-server, cross-server or unknown identity. Cross-server
examples are preferred at equal risk. The grouping avoids enumerating all
combinations. `whatif` includes only paths containing an added owner. SARIF
`codeFlows` and text show the representative paths.

`review_gate` selects the smallest set of owners at a single stage covering all
fully automatic paths of this rule, preferring a later stage on ties. Prompting
for all those owners would add a gate to each such path under the same model.
This is a per-rule recommendation. It does not solve a global minimum cut,
change a policy or guarantee that a real client will prompt.
