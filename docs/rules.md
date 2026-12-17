# Rule catalogue

Each finding has a rule ID, severity, target, file, line and remediation.
Evidence is limited to a match, path or description of what triggered the check.
WeaverWard omits raw config arguments, header values and inline commands from
messages. Treat paths, labels and other matched text as untrusted data.

A complete scan starts at 100. A high finding deducts 25, medium 10 and low 3,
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
retrieved pages, mail, issues and chat messages. A literal server-level
`autoApprove: true` is shown as context only. Per-tool lists, inherited policies,
disabled states and runtime approval prompts are not evaluated.

The JSON `paths` field contains alternatives, each with ordered stages of eligible
owners. In text, `|` separates owners at one stage and `OR` separates alternative
paths. `whatif` groups paths by the first stage supplied by an added owner. This
covers combinations involving new tools without repeating baseline-only paths
or expanding every possible sequence. SARIF points to a participating owner,
preferring an added owner in previews.
