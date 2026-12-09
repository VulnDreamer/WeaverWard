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
    r"\b(credential|password|secret|token|private key|keychain|vault)s?\b",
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
        "Deletion should require confirmation and be scoped to a safe "
        "directory/record set.",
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
    haystack = name.replace("_", " ").replace("-", " ") + "\n" + "\n".join(texts)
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
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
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
                        message="lookalike tool names (possible shadowing)",
                        fix="Rename one tool so the agent (and reviewers) "
                        "cannot confuse them.",
                        location="tool list",
                    )
                )
    return findings


# --- FLOW-* -----------------------------------------------------------------

_EGRESS = {"network_egress", "send_message"}


def _holders(capabilities: dict[str, set[str]], caps: set[str]) -> list[str]:
    return sorted(
        owner for owner, owned in capabilities.items() if owned & caps
    )


def flow_findings(capabilities: dict[str, set[str]]) -> list[Finding]:
    """Toxic combinations across the whole scanned tool surface."""
    findings: list[Finding] = []
    sensitive = _holders(capabilities, {"read_sensitive"})
    readers = _holders(capabilities, {"read_files", "read_sensitive"})
    egress = _holders(capabilities, _EGRESS)
    shell = _holders(capabilities, {"shell"})
    writers = _holders(capabilities, {"write_files", "delete"})

    if sensitive and egress:
        findings.append(
            Finding(
                rule="FLOW-001",
                severity="high",
                server=", ".join(sorted(set(sensitive + egress))),
                message=(
                    "toxic flow: sensitive-data access "
                    f"({', '.join(sensitive)}) combined with outbound channel "
                    f"({', '.join(egress)}) forms a complete exfiltration chain"
                ),
                fix="Break the chain: remove one side, broker secrets "
                "outside the agent, or gate egress with an allowlist.",
                location="capability graph",
                evidence=f"{', '.join(sensitive)} -> {', '.join(egress)}",
            )
        )
    if readers and shell:
        findings.append(
            Finding(
                rule="FLOW-002",
                severity="high",
                server=", ".join(sorted(set(readers + shell))),
                message=(
                    "toxic flow: file/sensitive reading "
                    f"({', '.join(readers)}) combined with shell execution "
                    f"({', '.join(shell)}) lets read data be processed and "
                    "sent anywhere the shell can reach"
                ),
                fix="Sandbox the shell (no network, scoped filesystem) or "
                "drop one of the two capabilities.",
                location="capability graph",
                evidence=f"{', '.join(readers)} -> {', '.join(shell)}",
            )
        )
    if writers and egress and readers:
        findings.append(
            Finding(
                rule="FLOW-003",
                severity="medium",
                server=", ".join(sorted(set(readers + writers + egress))),
                message=(
                    "broad blast radius: read + write/delete + egress "
                    "capabilities coexist across the tool surface"
                ),
                fix="Split roles per agent: a reader agent should not also "
                "hold write and egress tools.",
                location="capability graph",
                evidence=(
                    f"read={', '.join(readers)}; write={', '.join(writers)}; "
                    f"egress={', '.join(egress)}"
                ),
            )
        )
    return findings
