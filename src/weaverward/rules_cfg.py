"""Offline launcher and configuration checks. Never render argument values."""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import parse_qsl, urlsplit

from .capabilities import assess
from .findings import Finding
from .rules_inj import scan_text

_SECRET_KEY = re.compile(
    r"api[_-]?key|access[_-]?token|^key$|auth(?:orization)?$|bearer|credential|password|passwd|"
    r"private[_-]?key|secret|session|token",
    re.I,
)
_REFERENCE = re.compile(r"(?:Bearer\s+)?(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|%[\w]+%)", re.I)
_SECRET_VALUE = re.compile(
    r"(?<![\w-])(?:(?:sk-|gh[pousr]_|github_pat_|xox[bp]-)[\w-]{12,}|AKIA[A-Z0-9]{16}"
    r"|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,})"
)
_SHELLS = {"sh", "bash", "dash", "zsh", "cmd", "powershell", "pwsh", "wsl"}
_JS_PIN = re.compile(r"(?:@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")
_PY_PIN = re.compile(r"[\w.-]+(?:\[[\w.,-]+\])?==\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)?")
_DIGEST = re.compile(r".+@sha256:[0-9a-fA-F]{64}")
_TAKES_VALUE = {
    "--registry",
    "--userconfig",
    "--cache",
    "--prefix",
    "--call",
    "-c",
    "--node-options",
    "--env-file",
    "--port",
    "--host",
    "--python",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--with",
    "--with-requirements",
    "--python-platform",
    "--directory",
    "--project",
    "--config-file",
    "--cache-dir",
    "--name",
    "--network",
    "--volume",
    "--mount",
    "--env",
    "-e",
    "-v",
    "-u",
    "-w",
    "--user",
    "--workdir",
    "--entrypoint",
    "--platform",
    "--pull",
    "--publish",
}


def _literal(value: object) -> bool:
    return (
        isinstance(value, str) and bool(value.strip()) and not _REFERENCE.fullmatch(value.strip())
    )


def _url_secret(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return _literal(parts.password) or any(
        _SECRET_KEY.search(key) and _literal(value) for key, value in parse_qsl(parts.query)
    )


def _launcher(cfg: dict) -> tuple[str, list[str]]:
    command = cfg.get("command")
    args = cfg.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("expected an array of string arguments")
    if command is not None and not isinstance(command, str):
        raise ValueError("expected a string command")
    base = re.split(r"[/\\]", (command or "").strip().strip('"'))[-1].lower()
    return re.sub(r"\.(exe|bat|cmd)$", "", base), args


def _unpinned(command: str, args: list[str]) -> int | None:
    """Identify the package position. Stop before arguments to the launched program."""
    if command not in {"npx", "bunx", "pnpm", "uvx", "docker"}:
        return None
    if command in {"pnpm", "docker"}:
        if not args or args[0] != ("dlx" if command == "pnpm" else "run"):
            return None
        i = 1
    else:
        i = 0
    explicit = {"--from"} if command == "uvx" else {"--package"}
    if command == "npx":
        explicit.add("-p")
    while i < len(args):
        arg = args[i]
        flag, sep, value = arg.partition("=")
        if flag in explicit:
            if not sep:
                i += 1
                if i >= len(args):
                    return None
                value = args[i]
            arg = value
        elif arg.startswith("-"):
            takes_value = flag in _TAKES_VALUE or (flag == "-p" and command == "docker")
            i += 2 if takes_value and not sep else 1
            continue
        if arg.startswith((".", "/", "\\")) or re.match(r"^[A-Za-z]:[/\\]", arg):
            return None
        if command == "docker":
            pinned = _DIGEST.fullmatch(arg)
        else:
            pinned = _JS_PIN.fullmatch(arg) or (command == "uvx" and _PY_PIN.fullmatch(arg))
        return None if pinned else i
    return None


def check_server(name: str, cfg: dict, *, line: Callable[..., int] = lambda *_: 1) -> list[Finding]:
    findings: list[Finding] = []
    command, args = _launcher(cfg)

    def secret(field: str, key: str | int | None = None):
        label = field if key is None else f"{field}.{key}"
        findings.append(
            Finding(
                "CFG-001",
                "high",
                name,
                f"possible plaintext secret in {label} (value redacted)",
                "Use a secret reference or credential store and rotate the exposed value.",
                location=label,
                line=line(field) if key is None else line(field, key),
            )
        )

    for section in ("env", "headers", "http_headers"):
        block = cfg.get(section, {})
        if not isinstance(block, dict):
            raise ValueError(f"expected a mapping for {section}")
        for key, value in block.items():
            if _literal(value) and (_SECRET_KEY.search(key) or _SECRET_VALUE.search(value)):
                secret(section, key)
    for i, arg in enumerate(args):
        flag, sep, value = arg.partition("=")
        prev = args[i - 1] if i else ""
        if (
            _SECRET_VALUE.search(arg)
            or _url_secret(arg)
            or (sep and _SECRET_KEY.search(flag.lstrip("-")) and _literal(value))
            or (
                prev.startswith("-")
                and "=" not in prev
                and _SECRET_KEY.search(prev.lstrip("-"))
                and not arg.startswith("-")
                and _literal(arg)
            )
        ):
            secret("args", i)

    index = _unpinned(command, args)
    if index is not None:
        pin = {
            "docker": "an immutable image digest (@sha256:…)",
            "uvx": "an exact version (pkg==1.2.3)",
        }
        findings.append(
            Finding(
                "CFG-002",
                "medium",
                name,
                f"unpinned dependency fetched at launch via {command}",
                "Pin " + pin.get(command, "an exact version (pkg@1.2.3)") + ".",
                "args",
                line=line("args", index),
            )
        )

    if command in _SHELLS:
        findings.append(
            Finding(
                "CFG-003",
                "high",
                name,
                f"server launched through a shell ({command})",
                "Invoke the server binary directly to reduce command injection risk.",
                "command",
                line=line("command"),
            )
        )
        for i, arg in enumerate(args[:-1]):
            if arg.lower() in {"-c", "/c", "-command", "-lc"}:
                for finding in scan_text(" ".join(args[i + 1 :]), name, "inline shell command"):
                    finding.evidence = "[command omitted]"
                    finding.line = line("args", i + 1)
                    findings.append(finding)
                break

    if not isinstance(cfg.get("env_http_headers", {}), dict):
        raise ValueError("expected a mapping for env_http_headers")
    url = cfg.get("url", "")
    if not isinstance(url, str):
        raise ValueError("expected a string URL")
    if url:
        if _SECRET_VALUE.search(url) or _url_secret(url):
            secret("url")
        if url.lower().startswith("http://"):
            findings.append(
                Finding(
                    "CFG-004",
                    "high",
                    name,
                    "remote MCP server over plain HTTP",
                    "Use HTTPS to protect tool definitions in transit.",
                    "url",
                    line=line("url"),
                )
            )
        if not (
            cfg.get("bearer_token_env_var")
            or any(
                _SECRET_KEY.search(key) and value
                for section in ("headers", "http_headers", "env_http_headers")
                for key, value in (cfg.get(section) or {}).items()
            )
        ):
            findings.append(
                Finding(
                    "CFG-005",
                    "medium",
                    name,
                    "no authentication header configured",
                    "Configure authentication or verify that the endpoint is intentionally public.",
                    "url",
                    line=line("url"),
                )
            )
    return findings


def server_capabilities(name: str, cfg: dict):
    command, args = _launcher(cfg)
    # Omit values following secret flags, URLs and key/value assignments.
    hints = tuple(
        arg
        for i, arg in enumerate(args)
        if not arg.startswith("-")
        and not _SECRET_VALUE.search(arg)
        and "://" not in arg
        and ("=" not in arg or "==" in arg)
        and not (i and args[i - 1].startswith("-") and _SECRET_KEY.search(args[i - 1]))
    )
    return assess(
        name,
        [],
        launcher=command,
        arguments=hints,
        shell=command in _SHELLS,
        remote=bool(cfg.get("url")) or any("://" in arg for arg in args),
    )
