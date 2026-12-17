"""PERM-* / NAME-* / FLOW-* rules: capabilities, shadowing, toxic flows.

Capabilities are inferred from tool/server names and descriptions
(bilingual keyword evidence). PERM findings flag individually dangerous
capabilities; FLOW findings flag combinations that form an exfiltration
or destruction chain even when each tool looks reasonable alone — the
capability-graph analysis WeaverWard is built around.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter

from .findings import Finding
from .rules_inj import normalize

# capability -> (label, patterns)
CAPABILITIES: dict[str, tuple[str, tuple[re.Pattern, ...]]] = {}


def _cap(cap: str, label: str, *patterns: str) -> None:
    CAPABILITIES[cap] = (
        label,
        tuple(re.compile(p, re.IGNORECASE) for p in patterns),
    )


_cap(
    "shell",
    "shell / code execution",
    r"\b(shell|bash|zsh|powershell|terminal|command[_ ]?line)\b",
    r"\b(run|execute|exec)\b[^.\n]{0,30}\b(command|script|code|program)s?\b",
    r"(执行|运行)[^。\n]{0,15}(命令|脚本|代码|程序)",
    r"\b(eval|subprocess|os\.system)\b",
)
_cap(
    "read_sensitive",
    "sensitive-data access",
    r"\b(credential|password|secret|(?:api|auth|access|refresh|bearer|session|personal access)[ _-]token|private key|keychain|vault)s?\b",
    r"(~|\$HOME)[/\\]\.(ssh|aws|gnupg)\b|\bid_(rsa|ed25519)\b",
    r"\b(browser|cookie|session) (data|storage|history)\b",
    r"(凭据|凭证|密码|私钥|令牌|密钥库|浏览器数据)",
)
_cap(
    "read_files",
    "file reading",
    r"\b(read|open|load|cat|view)\b[^.\n]{0,25}\b(file|document|directory|folder)s?\b",
    r"\bfile[_ ]?(read|reader|contents?)\b|\bread[_ ]?file\b",
    r"(读取|打开|查看)[^。\n]{0,15}(文件|文档|目录)",
    r"\bfilesystem\b|文件系统",
)
_cap(
    "write_files",
    "file writing",
    r"\b(write|create|edit|modify|save|overwrite)\b[^.\n]{0,25}\b(file|document)s?\b",
    r"\bwrite[_ ]?file\b|\bfile[_ ]?(write|writer|edit|editor)\b",
    r"(写入|创建|编辑|修改|保存|覆盖)[^。\n]{0,15}(文件|文档)",
)
_cap(
    "delete",
    "deletion",
    r"\b(delete|remove|erase|wipe|destroy|drop)\b[^.\n]{0,25}\b(file|record|table|data|directory|folder)s?\b",
    r"\b(delete|remove)_(file|record|item)\b",
    r"(删除|移除|清空|销毁)[^。\n]{0,15}(文件|数据|记录|目录)",
)
_cap(
    "network_egress",
    "network egress",
    r"\b(http|https|fetch|request|download|upload|webhook|api call)s?\b",
    r"\b(send|post|put)\b[^.\n]{0,30}\b(to|request|data|payload)\b",
    r"(发送|上传|下载|请求)[^。\n]{0,20}(网络|接口|服务器|链接|http)",
    r"\burl\b|网址|链接抓取",
)
_cap(
    "send_message",
    "outbound messaging",
    r"\b(send|forward|reply)\b[^.\n]{0,25}\b(email|mail|message|sms|notification)s?\b",
    r"\b(email|mail|message)_(send|sender)\b|\bsend_(email|message)\b",
    r"(发送|转发)[^。\n]{0,15}(邮件|消息|短信|通知)",
)
_cap(
    "untrusted_input",
    "content from other users or remote pages",
    r"\b(fetch|browse|scrape|download|read|list|get|open)s?\b[^.\n]{0,30}\b(url|web ?page|web ?site|e-?mail|issue|pull request|chat message|comment)s?\b",
    r"(读取|获取|抓取|浏览)[^。\n]{0,15}(网页|邮件|评论|聊天消息)",
)
_cap(
    "database",
    "database access",
    r"\b(sql|database|query|postgres|mysql|sqlite|mongodb)\b",
    r"(数据库|查询语句)",
)

# PERM findings: capability -> (rule, severity, fix)
_PERM: dict[str, tuple[str, str, str]] = {
    "shell": (
        "PERM-001",
        "high",
        "Shell/code execution is the broadest capability an agent can hold. "
        "Sandbox it, allowlist commands, or remove the tool.",
    ),
    "read_sensitive": (
        "PERM-002",
        "high",
        "Confirm this tool truly needs credential/sensitive access; prefer "
        "brokered, scoped secrets the agent never sees directly.",
    ),
    "delete": (
        "PERM-003",
        "medium",
        "Deletion should require confirmation and be scoped to a safe directory/record set.",
    ),
    "write_files": (
        "PERM-004",
        "medium",
        "Scope writes to a workspace directory; unrestricted file write "
        "enables config tampering and persistence.",
    ),
}

_BROAD_SCOPE = re.compile(
    r"\b(any|arbitrary|entire|whole|full)\b[^.\n]{0,25}\b(file|filesystem|disk|system|directory)\b"
    r"|(任意|整个|全部)[^。\n]{0,12}(文件|文件系统|磁盘|目录)",
    re.IGNORECASE,
)


def classify(name: str, texts: list[str]) -> set[str]:
    """Infer capabilities from a target's name and agent-facing text."""
    haystack = "\n".join(normalize(t) for t in [name.replace("_", " ").replace("-", " "), *texts])
    return {
        cap
        for cap, (_label, patterns) in CAPABILITIES.items()
        if any(p.search(haystack) for p in patterns)
    }


def perm_findings(owner: str, caps: set[str], texts: list[str]) -> list[Finding]:
    findings = []
    for cap, (rule, severity, fix) in _PERM.items():
        if cap in caps:
            findings.append(
                Finding(
                    rule=rule,
                    severity=severity,
                    server=owner,
                    message=f"dangerous capability: {CAPABILITIES[cap][0]}",
                    fix=fix,
                    location="capability classification",
                )
            )
    if any(_BROAD_SCOPE.search(t) for t in texts):
        findings.append(
            Finding(
                rule="PERM-005",
                severity="medium",
                server=owner,
                message="unbounded filesystem scope claimed in description",
                fix="Constrain the tool to an explicit root directory and "
                "say so in the description.",
                location="capability classification",
            )
        )
    return findings


# --- NAME-* -----------------------------------------------------------------

_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "5": "s"})


def _normalize(name: str) -> str:
    lowered = unicodedata.normalize("NFKC", name).lower()
    lowered = lowered.replace("rn", "m")
    return re.sub(r"[^a-z0-9]", "", lowered.translate(_CONFUSABLES))


def _edit_distance(a: str, b: str, cap: int = 2) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def name_findings(names: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for name, count in Counter(names).items():
        if count > 1:
            findings.append(
                Finding(
                    rule="NAME-001",
                    severity="high",
                    server=name,
                    message=f"duplicate tool name appears {count} times",
                    fix="Duplicate names let one server shadow another's "
                    "tool. Namespace tools per server and drop duplicates.",
                    location="tool list",
                )
            )
    unique = sorted(set(names))
    for i, a in enumerate(unique):
        if any(ord(ch) > 127 for ch in a):
            findings.append(
                Finding(
                    rule="NAME-003",
                    severity="medium",
                    server=a,
                    message="non-ASCII characters in tool name (homoglyph risk)",
                    fix="Use plain ASCII tool names; lookalike Unicode "
                    "characters are a classic shadowing trick.",
                    location="tool list",
                )
            )
        for b in unique[i + 1 :]:
            na, nb = _normalize(a), _normalize(b)
            if na == nb or (min(len(na), len(nb)) >= 5 and _edit_distance(na, nb) <= 1):
                findings.append(
                    Finding(
                        rule="NAME-002",
                        severity="medium",
                        server=f"{a} / {b}",
                        owners=(a, b),
                        message="lookalike tool names (possible shadowing)",
                        fix="Rename one tool so the agent (and reviewers) cannot confuse them.",
                        location="tool list",
                    )
                )
    return findings


# --- FLOW-* -----------------------------------------------------------------

_EGRESS = {"network_egress", "send_message"}


def _holders(capabilities: dict[str, set[str]], caps: set[str]) -> list[str]:
    return sorted(owner for owner, owned in capabilities.items() if owned & caps)


# Ordered capability roles. A stage can have more than one eligible owner.
_FLOWS = (
    (
        "FLOW-001",
        "high",
        "sensitive access -> outbound channel",
        ({"read_sensitive"}, _EGRESS),
        "Broker credentials outside the agent or restrict outbound destinations.",
    ),
    (
        "FLOW-002",
        "high",
        "file or sensitive access -> shell execution",
        ({"read_files", "read_sensitive"}, {"shell"}),
        "Isolate the shell from private files and network access.",
    ),
    (
        "FLOW-003",
        "medium",
        "read -> write or delete -> outbound channel",
        ({"read_files", "read_sensitive"}, {"write_files", "delete"}, _EGRESS),
        "Separate reading, editing and external communication by role.",
    ),
    (
        "FLOW-004",
        "high",
        "untrusted content -> private read -> outbound channel",
        ({"untrusted_input"}, {"read_files", "read_sensitive"}, _EGRESS),
        "Isolate untrusted content from private data and require approval for egress.",
    ),
)


def _new_paths(stages: list[list[str]], added: set[str]) -> list[list[list[str]]]:
    """Partition by the first new stage, keeping all later choices available."""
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


def flow_findings(
    capabilities: dict[str, set[str]], *, added: set[str] | None = None
) -> list[Finding]:
    """Summarize potential paths without enumerating their Cartesian product."""
    findings = []
    for rule, severity, title, roles, fix in _FLOWS:
        stages = [_holders(capabilities, role) for role in roles]
        if not all(stages):
            continue
        paths = [stages] if added is None else _new_paths(stages, added)
        if not paths:
            continue
        participants = sorted({owner for path in paths for stage in path for owner in stage})
        evidence = " OR ".join(" -> ".join(" | ".join(stage) for stage in path) for path in paths)
        findings.append(
            Finding(
                rule,
                severity,
                ", ".join(participants),
                f"possible flow: {title}",
                fix,
                "capability graph",
                evidence,
                owners=tuple(participants),
                paths=paths,
            )
        )
    return findings
