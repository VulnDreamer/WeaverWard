"""Command line for offline scans and additive installation previews."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .audit import load_mcp_config, scan_config, scan_document, scan_tools, whatif
from .findings import SEVERITY, Finding, Report
from .render import (
    render_json,
    render_markdown,
    render_sarif,
    render_text,
    score,
    visible,
)
from .rules_cfg import check_server
from .scanner import SCAN_ERRORS, reason, scan_path

# Retain imports used by v0.2 callers.
__all__ = [
    "Finding",
    "Report",
    "check_server",
    "load_mcp_config",
    "main",
    "render_json",
    "render_markdown",
    "render_sarif",
    "render_text",
    "scan_config",
    "scan_document",
    "scan_path",
    "scan_tools",
    "score",
    "whatif",
]
_FORMATS = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "sarif": render_sarif,
}
_RANK = {**SEVERITY, "never": 5}


def _write(report: Report, args: argparse.Namespace):
    outputs = [p for p in (args.output, args.sarif_output) if p]
    if not outputs:
        print(_FORMATS[args.format](report))
        return
    inputs = {Path(file).resolve() for file in report.scanned}
    if report.policy:
        inputs.add(Path(report.policy).resolve())
    inputs.update(Path(s["file"]).absolute() for s in report.skipped)
    inputs.update(Path(file).absolute() for file in report.excluded)
    if len(set(p.resolve() for p in outputs)) < len(outputs):
        raise ValueError("report output paths must differ")
    for path in outputs:
        if (
            path.is_symlink()
            or path.resolve() in inputs
            or (path.exists() and path.stat().st_nlink > 1)
        ):
            raise ValueError("refusing to overwrite a scan input or linked output")
    rendered = _FORMATS[args.format](report)
    if args.sarif_output:
        args.sarif_output.write_text(render_sarif(report) + "\n", encoding="utf-8")
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"report written to {visible(str(args.output))}", file=sys.stderr)
    else:
        print(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="weaverward", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan", help="audit a config, metadata export, instruction file or directory"
    )
    scan.add_argument("path", type=Path)
    scan.add_argument(
        "--exclude", action="append", default=[], help="repeatable directory-scan glob"
    )
    scan.add_argument(
        "--no-ignore", action="store_true", help="disregard the root .weaverwardignore"
    )
    scan.add_argument("--strict", action="store_true", help="exit 2 for skipped or missing inputs")
    preview = sub.add_parser(
        "whatif", help="preview adding a config or tool list to an existing one"
    )
    preview.add_argument("baseline", type=Path)
    preview.add_argument("candidate", type=Path)
    for command in (scan, preview):
        command.add_argument(
            "--policy", type=Path, help="explicit MCP approval settings for a single scope"
        )
        command.add_argument("--format", choices=_FORMATS, default="text")
        command.add_argument("--output", type=Path, help="write the primary report to this file")
        command.add_argument(
            "--sarif-output", type=Path, help="also write SARIF from this same scan"
        )
        command.add_argument(
            "--fail-on", choices=_RANK, default="high", help="minimum severity for exit 1"
        )
    ui = sub.add_parser("dashboard", help="open a local inventory comparison")
    ui.add_argument("--port", type=int, default=0)
    ui.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "dashboard":
        from .dashboard import serve

        serve(args.port, not args.no_browser)
        return 0
    try:
        if args.command == "scan":
            report = scan_path(
                args.path, exclude=args.exclude, no_ignore=args.no_ignore, policy=args.policy
            )
        else:
            report = whatif(args.baseline, args.candidate, policy=args.policy)
        _write(report, args)
    except SCAN_ERRORS as exc:
        print(f"weaverward: {visible(reason(exc))}", file=sys.stderr)
        return 2
    if getattr(args, "strict", False) and not report.complete:
        return 2
    return int(any(_RANK[f.severity] >= _RANK[args.fail_on] for f in report.findings))


if __name__ == "__main__":
    raise SystemExit(main())
