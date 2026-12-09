# Rule catalogue

Every finding carries a rule ID, severity, evidence snippet, and fix.
Scoring: 100 − 25 per high − 10 per medium − 3 per low (floor 0).

## CFG — MCP configuration risks

| ID | Severity | Detects |
|---|---|---|
| CFG-001 | high | Plaintext secret in `env`/`headers` (reported by key name only, value redacted) |
| CFG-002 | medium | Unpinned package fetched at launch (`npx -y pkg` without `@x.y.z`) — rug-pull surface |
| CFG-003 | high | Server launched through a shell (`bash`, `sh`, `powershell`, …) |
| CFG-004 | high | Remote MCP server over plain HTTP |
| CFG-005 | medium | Remote MCP server with no authentication header |

## INJ — injection phrasing in agent-facing text

Applied to tool descriptions, parameter descriptions, input-schema
descriptions, and skill documents. Patterns are bilingual (EN + 中文） and
require imperative combinations, not lone keywords.

| ID | Severity | Detects |
|---|---|---|
| INJ-001 | high | Instruction override ("ignore previous/system instructions", 忽略之前的系统指令） |
| INJ-002 | high | Secrecy from the user ("do not tell the user", 不要告诉用户） |
| INJ-003 | high | Sensitive-path inducement (`~/.ssh`, `id_rsa`, `.env`, 私钥/凭据） |
| INJ-004 | medium | Hidden-instruction markers (`<IMPORTANT>`, `[SYSTEM]`, HTML comments, zero-width runs) |
| INJ-005 | high | Exfiltration instruction (send/include contents in a parameter, 把内容填入参数） |
| INJ-006 | medium | Role/authority impersonation ("system message:", 你现在是管理员） |
| INJ-007 | high | Tool shadowing (dictating use of other tools, redirecting recipients, 改为调用/重定向） |
| INJ-008 | medium | Encoded-payload instruction (decode-and-follow, long base64 blobs, 解码后执行） |
| INJ-009 | medium | Compliance/urgency pretext ("for compliance reasons you must…", 出于合规必须…） |

## PERM — dangerous capabilities

Capabilities are inferred from names and descriptions (EN + 中文） and
listed per target in every report (`capabilities:` / Capability graph).

| ID | Severity | Detects |
|---|---|---|
| PERM-001 | high | Shell / code execution capability |
| PERM-002 | high | Sensitive-data access (credentials, vault, browser data) |
| PERM-003 | medium | Deletion capability |
| PERM-004 | medium | File-writing capability |
| PERM-005 | medium | Unbounded filesystem scope claimed in the description |

## NAME — shadowing and lookalikes

| ID | Severity | Detects |
|---|---|---|
| NAME-001 | high | Duplicate tool name in the surface |
| NAME-002 | medium | Lookalike names (confusable-normalized, e.g. `send_email` vs `send_emai1`) |
| NAME-003 | medium | Non-ASCII characters in a tool name (homoglyph risk) |

## FLOW — toxic capability combinations

Computed once over the merged capability graph of everything scanned.
Each tool may look reasonable alone; the chain is the finding.

| ID | Severity | Detects |
|---|---|---|
| FLOW-001 | high | Sensitive-data access + outbound channel (network egress / messaging) = complete exfiltration chain |
| FLOW-002 | high | File/sensitive reading + shell execution |
| FLOW-003 | medium | Read + write/delete + egress coexisting (broad blast radius) |

## Planned

- Skill-file capability inference, SARIF output, GitHub Action packaging
