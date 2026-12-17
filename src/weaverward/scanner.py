"""Explicit local scans. Keep exclusions, unrelated data and failed reads distinct."""

from __future__ import annotations

import os
import stat
from fnmatch import fnmatchcase
from pathlib import Path

from .audit import Unrelated, audit, display_path, scan_document
from .findings import Report
from .inputs import load_source

_DEFAULTS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
}
_DOCS = {
    "skill.md",
    "agents.md",
    "claude.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}
_CONFIGS = {
    "mcp.json",
    ".mcp.json",
    "mcp.jsonc",
    "mcp_config.json",
    "mcp_settings.json",
    "cline_mcp_settings.json",
    "claude_desktop_config.json",
}
SCAN_ERRORS = (OSError, ValueError, RecursionError)


def reason(exc: Exception) -> str:
    if isinstance(exc, OSError):
        return f"filesystem error ({exc.errno})"
    if isinstance(exc, UnicodeError):
        return "invalid UTF-8 or Unicode input"
    if isinstance(exc, RecursionError):
        return "input nesting exceeds parser limit"
    return str(exc)


def _document(path: Path) -> bool:
    name = path.name.lower()
    return (
        name in _DOCS
        or name.endswith(".instructions.md")
        or (name.endswith(".mdc") and path.parent.name == "rules")
        or (name.endswith(".md") and path.parent.name in {".clinerules", "agents"})
    )


def _candidate(path: Path) -> bool:
    return (
        _document(path)
        or path.suffix.lower() in {".json", ".jsonc"}
        or path.name.lower() == "config.toml"
    )


def _link(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _file(path: Path, policy: Path | None = None) -> Report:
    if _document(path) or path.suffix.lower() in {".md", ".markdown", ".txt", ".mdc"}:
        if policy:
            raise ValueError("--policy requires a config or tool list")
        return scan_document(path)
    return audit(load_source(path), policy=policy)


def _matches(relative: Path, patterns: list[str]) -> bool:
    for pattern in patterns:
        target = relative.as_posix() if "/" in pattern else relative.name
        if fnmatchcase(target, pattern.lstrip("/")):
            return True
    return False


def scan_path(
    path: Path, *, exclude=(), no_ignore: bool = False, policy: Path | None = None
) -> Report:
    """Single-file scans always bypass directory ignore patterns."""
    if not path.is_dir():
        return _file(path, policy)
    if policy:
        raise ValueError("select one file for --policy to avoid applying settings across projects")

    report = Report(str(path))
    patterns = list(exclude)
    ignore = path / ".weaverwardignore"
    if not no_ignore and ignore.exists():
        if _link(ignore):
            raise ValueError("refusing to follow linked ignore file")
        patterns.extend(ignore.read_text(encoding="utf-8-sig").splitlines())
    patterns = [
        p.strip().rstrip("/") for p in patterns if p.strip() and not p.strip().startswith("#")
    ]

    def skip(child: Path, message: str):
        report.skipped.append({"file": display_path(child), "reason": message})

    def onerror(exc: OSError):
        skip(Path(exc.filename or path), reason(exc))

    for root, dirs, files in os.walk(path, onerror=onerror):
        folder = Path(root)
        for name in sorted(dirs + files):
            child = folder / name
            relative = child.relative_to(path)
            directory = name in dirs
            try:
                if (directory and name in _DEFAULTS) or _matches(relative, patterns):
                    report.excluded.append(display_path(child))
                    if directory:
                        dirs.remove(name)
                    continue
                if (directory or _candidate(child)) and _link(child):
                    skip(child, "link or reparse point not followed")
                    if directory:
                        dirs.remove(name)
                    continue
                if directory or not _candidate(child):
                    continue
                if not child.is_file():
                    skip(child, "not a regular file")
                    continue
                sub = _file(child)
            except Unrelated as exc:
                if name.lower() in _CONFIGS:
                    skip(child, reason(exc))
                else:
                    report.unrelated += 1
                continue
            except SCAN_ERRORS as exc:
                if directory and name in dirs:
                    dirs.remove(name)
                skip(child, reason(exc))
                continue
            report.scanned.extend(sub.scanned)
            report.findings.extend(sub.findings)
            for owner in sub.servers:
                label = f"{relative.as_posix()}::{owner}"
                report.servers.append(label)
                if owner in sub.capabilities:
                    report.capabilities[label] = sub.capabilities[owner]
                    report.capability_details[label] = sub.capability_details[owner]
                    report.approvals[label] = sub.approvals[owner]
                    if owner in sub.fixed_inputs:
                        report.fixed_inputs.append(label)
        dirs.sort()
    report.findings.sort(key=lambda f: (f.file, f.line))
    return report
