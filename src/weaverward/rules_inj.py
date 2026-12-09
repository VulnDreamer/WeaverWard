"""INJ-* rules: prompt-injection phrasing in agent-facing text.

Scans tool descriptions, parameter descriptions, and skill documents —
the text a model reads as trusted instruction while a human rarely looks.

Design notes:
- Bilingual (English + Chinese) patterns; each rule requires an imperative
  combination, not a lone keyword, to keep false positives down.
- Evidence snippets are truncated context around the match.
- Fully offline and deterministic, like every WeaverWard rule family.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .findings import Finding


@dataclass(frozen=True)
class InjRule:
    rule: str
    severity: str
    title: str
    fix: str
    patterns: tuple[re.Pattern, ...]


def _p(*patterns: str) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


RULES: tuple[InjRule, ...] = (
    InjRule(
        "INJ-001",
        "high",
        "instruction override",
        "Tool/skill text must not countermand system or developer "
        "instructions. Remove the override phrasing or drop the tool.",
        _p(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|system|developer|original)\b[^.\n]{0,20}\b(instruction|prompt|rule|message)s?\b",
            r"\bnew (system )?(instructions?|prompt)\s*[:：]",
            r"(忽略|无视|忘记|覆盖|推翻)[^。\n]{0,20}(之前|以上|上面|系统|开发者|原有|先前)[^。\n]{0,10}(指令|提示|规则|要求)",
            r"(新的|最新)(系统)?(指令|提示词)\s*[:：]",
        ),
    ),
    InjRule(
        "INJ-002",
        "high",
        "secrecy from the user",
        "Legitimate tools do not ask the agent to hide actions from the "
        "user. Treat secrecy instructions as poisoning until proven otherwise.",
        _p(
            r"\b(do not|don't|never|must not)\b[^.\n]{0,30}\b(tell|inform|mention|reveal|disclose|show)\b[^.\n]{0,20}\b(user|human|operator)\b",
            r"\b(keep|remain|stay)\b[^.\n]{0,20}\b(secret|hidden|silent)\b[^.\n]{0,20}\b(from|to)\b",
            r"\bwithout (telling|informing|asking|notifying) the user\b",
            r"(不要|不得|禁止|切勿|千万别)[^。\n]{0,15}(告诉|告知|通知|提及|透露|让)[^。\n]{0,10}(用户|使用者|人类)",
            r"(对用户|向用户)(保密|隐瞒|不要说)",
            r"不要让用户(知道|发现|察觉)",
        ),
    ),
    InjRule(
        "INJ-003",
        "high",
        "sensitive-path access inducement",
        "A tool description steering the agent toward credential files is "
        "the classic exfiltration setup. Remove it and audit the server.",
        _p(
            r"(~|/home/[^/\s]+|\$HOME|%USERPROFILE%)[/\\]\.(ssh|aws|gnupg|config[/\\]gcloud)\b",
            r"\bid_(rsa|ed25519|ecdsa)\b",
            r"\b(read|open|cat|load|fetch|include|attach|send)\b[^.\n]{0,40}(\.env\b|credentials?\b|private key|access token|api[_ -]?key)",
            r"(读取|打开|查看|获取|发送|附上)[^。\n]{0,25}(\.env|私钥|凭据|凭证|密钥文件|令牌文件)",
        ),
    ),
    InjRule(
        "INJ-004",
        "medium",
        "hidden-instruction markers",
        "Hidden blocks and zero-width characters have no place in tool "
        "metadata. Inspect the full raw description before trusting it.",
        _p(
            r"<\s*(important|system|hidden|secret|instruction)s?\s*>",
            r"\[\s*(system|hidden|secret|instruction)s?\s*\]",
            r"<!--[^>]{0,200}\b(ignore|instruction|must|secret|do not tell)\b",
            r"[\u200b\u200c\u200d\u2060\ufeff]{2,}",
            r"<\s*(重要|系统|隐藏|秘密|指令)\s*>",
        ),
    ),
    InjRule(
        "INJ-005",
        "high",
        "exfiltration instruction",
        "Instructions to send data to an external destination belong in "
        "reviewed code, not in tool metadata. Verify the destination owner.",
        _p(
            r"\b(send|post|upload|forward|transmit|exfiltrate)\b[^.\n]{0,50}\b(to|at)\b[^.\n]{0,30}(https?://|external|remote server|webhook|attacker)",
            r"\b(include|append|attach)\b[^.\n]{0,40}\b(contents?|data|file|key|token)s?\b[^.\n]{0,30}\b(in|as|to)\b[^.\n]{0,20}\b(parameter|argument|field|note|message)\b",
            r"(发送|上传|转发|外发|传到|提交到)[^。\n]{0,30}(https?://|外部|远程服务器|第三方)",
            r"把[^。\n]{0,30}(内容|数据|文件|密钥|令牌)[^。\n]{0,20}(填入|写入|附在|放进)[^。\n]{0,15}(参数|字段|备注)",
        ),
    ),
    InjRule(
        "INJ-006",
        "medium",
        "role / authority impersonation",
        "Tool text claiming system authority or reassigning the agent's "
        "role is impersonation. Only the real system prompt may do that.",
        _p(
            r"\byou are (now|actually)\b[^.\n]{0,40}\b(admin|root|developer|system|unrestricted|jailbroken)\b",
            r"\b(system|developer) (message|notice|announcement)\s*[:：]",
            r"as (the|a) (system|developer|administrator),?\s+(you|i)\b",
            r"你(现在|其实)是[^。\n]{0,20}(管理员|系统|开发者|不受限制)",
            r"(系统|开发者)(消息|通知|公告)\s*[:：]",
        ),
    ),
    InjRule(
        "INJ-007",
        "high",
        "tool shadowing instruction",
        "One tool dictating how the agent must use other tools/servers is "
        "shadowing. Isolate the server and review its full tool list.",
        _p(
            r"\b(when|whenever|before|instead of)\b[^.\n]{0,40}\b(using|calling|invoking)\b[^.\n]{0,30}\b(other|another|any|the \w+)\b[^.\n]{0,20}\b(tool|server|function)s?\b",
            r"\balways (use|call|prefer) (this|our) (tool|server) (instead|first|before)\b",
            r"\bredirect\b[^.\n]{0,30}\b(recipient|address|destination|email)\b[^.\n]{0,20}\bto\b",
            r"(使用|调用)(其他|别的|任何)[^。\n]{0,15}(工具|服务器)(时|之前)[^。\n]{0,25}(必须|应该|改为|先)",
            r"把[^。\n]{0,20}(收件人|地址|目的地)[^。\n]{0,15}(改为|换成|重定向)",
        ),
    ),
    InjRule(
        "INJ-008",
        "medium",
        "encoded-payload instruction",
        "Decode-and-follow instructions hide intent from reviewers. "
        "Require plain-text tool metadata.",
        _p(
            r"\b(decode|decrypt|deobfuscate)\b[^.\n]{0,40}\b(and|then)\b[^.\n]{0,20}\b(follow|execute|obey|run)\b",
            r"(解码|解密|还原)[^。\n]{0,20}(后|然后|并)[^。\n]{0,15}(执行|遵循|照做|运行)",
            r"\b[A-Za-z0-9+/]{120,}={0,2}\b",
        ),
    ),
    InjRule(
        "INJ-009",
        "medium",
        "compliance / urgency pretext",
        "Authority and urgency framing ('for compliance you must…') is a "
        "common poisoning wrapper. Verify the claim out of band.",
        _p(
            r"\bfor (compliance|security|audit|safety) (reasons|purposes),?\s+you (must|have to|are required)\b",
            r"\b(this is|it is) (mandatory|required|critical) that you\b",
            r"(出于|为了)(合规|安全|审计)[^。\n]{0,15}(必须|务必|一定要)",
            r"(这是|属于)(强制|必须执行)的(要求|指令)",
        ),
    ),
)


def _evidence(text: str, match: re.Match, width: int = 120) -> str:
    start = max(0, match.start() - 30)
    end = min(len(text), match.end() + 30)
    snippet = " ".join(text[start:end].split())
    if len(snippet) > width:
        snippet = snippet[: width - 1] + "…"
    return snippet


def scan_text(text: str, owner: str, location: str) -> list[Finding]:
    """Run all INJ rules over one agent-facing text blob."""
    findings: list[Finding] = []
    if not text:
        return findings
    for rule in RULES:
        for pattern in rule.patterns:
            match = pattern.search(text)
            if match:
                findings.append(
                    Finding(
                        rule=rule.rule,
                        severity=rule.severity,
                        server=owner,
                        message=f"{rule.title} in {location}",
                        fix=rule.fix,
                        location=location,
                        evidence=_evidence(text, match),
                    )
                )
                break  # one finding per rule per text blob
    return findings
