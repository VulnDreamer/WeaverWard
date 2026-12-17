"""Collect independent, safe-to-display signals for each inferred capability."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from .findings import Assessment
from .rules_perm import classify

# The keys printed in evidence come from this table, never arbitrary argument values.
_FIELDS = {
    "path": "read_files",
    "filepath": "read_files",
    "filename": "read_files",
    "command": "shell",
    "cmd": "shell",
    "script": "shell",
    "url": "network_egress",
    "endpoint": "network_egress",
    "webhook": "network_egress",
    "recipient": "send_message",
    "to": "send_message",
}
_PACKAGES = {
    "@modelcontextprotocol/server-filesystem": ("read_files", "write_files"),
    "mcp-server-fetch": ("untrusted_input", "network_egress"),
}


def _fields(schema: object) -> Iterator[str]:
    if not isinstance(schema, dict):
        return
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for key, spec in properties.items():
            if isinstance(spec, dict):
                field = key.replace("_", "").lower()
                if field in _FIELDS and spec.get("type") == "string":
                    yield field
                yield from _fields(spec)
    for keyword in ("anyOf", "allOf", "oneOf"):
        branches = schema.get(keyword)
        if isinstance(branches, list):
            for sub in branches:
                yield from _fields(sub)
    yield from _fields(schema.get("items"))


def data_input(schema: object) -> str:
    """Can an agent select a variable input to a sink? Unknown stays reachable."""
    if not isinstance(schema, dict):
        return "unknown"
    if any(k in schema for k in ("$ref", "oneOf", "anyOf", "allOf", "patternProperties")):
        return "unknown"
    props = schema.get("properties", {})
    if not isinstance(props, dict):
        return "unknown"
    if any(
        isinstance(spec, dict)
        and "const" not in spec
        and "enum" not in spec
        and spec.get("type") == "string"
        for spec in props.values()
    ):
        return "variable"
    if schema.get("additionalProperties") is False and all(
        isinstance(spec, dict)
        and ("const" in spec or (isinstance(spec.get("enum"), list) and len(spec["enum"]) == 1))
        for spec in props.values()
    ):
        return "fixed"
    return "unknown"


def assess(
    name: str,
    texts: list[str],
    *,
    item: dict | None = None,
    launcher: str = "",
    arguments: tuple[str, ...] = (),
    shell: bool = False,
    remote: bool = False,
) -> dict[str, Assessment]:
    signals: dict[str, set[str]] = defaultdict(set)
    for cap in classify(name, []):
        signals[cap].add("name")
    for cap in classify("", texts):
        signals[cap].add("description/title")
    if launcher:
        for cap in classify("", [launcher]):
            signals[cap].add("launcher")
    if shell:
        signals["shell"].add("shell executable")
    if remote:
        signals["network_egress"].add("remote transport")
    for package, caps in _PACKAGES.items():
        if any(
            arg == package or arg.startswith((package + "@", package + "=="))
            for arg in (launcher, *arguments)
        ):
            for cap in caps:
                signals[cap].add("package " + package)
    if arguments:
        for cap in classify("", list(arguments)):
            signals[cap].add("launcher argument")

    annotations = (item or {}).get("annotations")
    if not isinstance(annotations, dict):
        annotations = {}
    if item:
        for key in ("inputSchema", "input_schema"):
            for field in _fields(item.get(key)):
                cap = _FIELDS[field]
                if cap == "read_files" and ("write_files" in signals or "delete" in signals):
                    # A path to be edited does not establish a read operation.
                    for operation in ("write_files", "delete"):
                        if operation in signals:
                            signals[operation].add("input." + field + ":string")
                else:
                    signals[cap].add("input." + field + ":string")
        if annotations.get("openWorldHint") is True:
            signals["network_egress"].add("openWorldHint")
        if annotations.get("destructiveHint") is True:
            for cap in ("delete", "write_files"):
                if cap in signals:
                    signals[cap].add("destructiveHint")
        if annotations.get("readOnlyHint") is True:
            for cap in ("read_files", "read_sensitive"):
                if cap in signals:
                    signals[cap].add("readOnlyHint")

    result = {}
    for cap, evidence in signals.items():
        # Hints and parameter aliases cannot inflate their own confidence.
        strong = any(s.startswith(("shell executable", "package ")) for s in evidence)
        named = "name" in evidence
        described = "description/title" in evidence
        schema = any(s.startswith("input.") for s in evidence)
        if strong or (named and described) or ((named or described) and schema):
            confidence = "high"
        elif named or described or "launcher" in evidence or "remote transport" in evidence:
            confidence = "medium"
        else:
            confidence = "low"
        result[cap] = Assessment(confidence, tuple(sorted(evidence)))
    return dict(sorted(result.items()))


def identity(item: dict, root: dict) -> tuple[str | None, str]:
    """Resolve an exported tool to a server without inferring it from a file name."""
    name = item["name"]
    match = re.fullmatch(r"mcp__(.+?)__(.+)", name)
    server = item.get("server", root.get("server"))
    if server is not None and (not isinstance(server, str) or not server):
        raise ValueError("expected a nonempty server label")
    if match:
        if server and server != match[1]:
            raise ValueError("conflicting server identities for tool")
        return match[1], match[2]
    return server, name
