"""Read declared approval settings without consulting or changing a running client."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from .findings import Approval
from .inputs import Key, Source, display_path, load_source

MAPPINGS = ("mcpServers", "servers", "context_servers", "mcp_servers")


def policy_source(path: Path | Source | None) -> Source | None:
    if path is None:
        return None
    source = path if isinstance(path, Source) else load_source(path)
    root = source.data
    if not isinstance(root, dict) or "projects" in root:
        raise ValueError("--policy requires settings for one client without nested projects")
    keys = [key for key in MAPPINGS if key in root]
    if len(keys) > 1 or (not keys and "permissions" not in root):
        raise ValueError("expected permissions or one MCP server mapping in --policy")
    if keys and not isinstance(root[keys[0]], dict):
        raise ValueError("invalid policy server mapping")
    if "permissions" in root and not isinstance(root["permissions"], dict):
        raise ValueError("invalid permissions mapping")
    return source


def _names(block: dict, key: str) -> list[str]:
    values = block.get(key, [])
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError(f"expected a string list for {key}")
    return values


@dataclass(frozen=True)
class Policy:
    source: Source
    prefix: Key = ()

    def resolve(self, server: str | None, tool: str | None) -> Approval:
        data = self.source.data
        if not isinstance(data, dict):
            return Approval()
        if not server:
            return Approval("unknown", "server identity required")
        parent = data
        for part in self.prefix[:-1]:
            parent = parent[part]
        prefix = self.prefix or next(((k,) for k in MAPPINGS if k in data), ())
        cfg = parent[prefix[-1]].get(server, {}) if prefix and server else {}
        if not isinstance(cfg, dict):
            raise ValueError("invalid policy server entry")
        path = display_path(self.source.path)
        choices = []

        def record(state, reason, *tail):
            choices.append(Approval(state, reason, path, self.source.line(*prefix, server, *tail)))

        for field, off in (("disabled", True), ("enabled", False)):
            if field in cfg and not isinstance(cfg[field], bool):
                raise ValueError(f"expected a boolean for {field}")
            if cfg.get(field) is off:
                record("blocked", field, field)
        for field in ("includeTools", "enabled_tools", "excludeTools", "disabled_tools"):
            if field not in cfg:
                continue
            entries = _names(cfg, field)
            include = field in {"includeTools", "enabled_tools"}
            if (include and not entries) or (tool and ((tool in entries) != include)):
                record("blocked", field, field)
            elif not tool and entries:
                record("unknown", f"{field} (tool inventory required)", field)

        for field in ("autoApprove", "alwaysAllow", "trust"):
            if field not in cfg:
                continue
            flag = cfg[field]
            if isinstance(flag, bool):
                # A disabled shortcut does not prove a human will be prompted.
                if flag:
                    record("auto", f"{field}=true", field)
            elif field != "trust":
                entries = _names(cfg, field)
                if tool and tool in entries:
                    record("auto", f"{field} (exact name)", field, entries.index(tool))
                elif not tool and entries:
                    record("unknown", f"{field} (tool inventory required)", field)
            else:
                raise ValueError("expected a boolean for trust")

        # Codex tool-specific settings override this server's default.
        tools = cfg.get("tools", {})
        override = tools.get(tool, {}) if isinstance(tools, dict) and tool else {}
        if not isinstance(override, dict):
            raise ValueError("invalid per-tool approval settings")
        if "approval_mode" in override:
            key = ("tools", tool, "approval_mode")
            mode = override["approval_mode"]
        elif (
            not tool
            and isinstance(tools, dict)
            and any(isinstance(v, dict) and "approval_mode" in v for v in tools.values())
        ):
            key, mode = ("tools",), "conditional"
        else:
            key = ("default_tools_approval_mode",)
            mode = cfg.get(key[0])
        if mode is not None:
            state = "manual" if mode == "prompt" else "auto" if mode == "approve" else "unknown"
            reviewer = override.get(
                "approvals_reviewer", cfg.get("approvals_reviewer", data.get("approvals_reviewer"))
            )
            if state == "manual" and reviewer == "auto_review":
                state = "unknown"
            record(state, "approval_mode" if state != "unknown" else "conditional approval", *key)

        if server:
            base = f"mcp__{server}__"
            for container, scope in (
                [(data, ()), (parent, prefix[:-1])] if parent is not data else [(data, ())]
            ):
                permissions = container.get("permissions", {})
                if not isinstance(permissions, dict):
                    raise ValueError("invalid permissions mapping")
                for action, state in (("deny", "blocked"), ("ask", "manual"), ("allow", "auto")):
                    for i, rule in enumerate(_names(permissions, action)):
                        if action == "allow" and not rule.startswith(base):
                            continue
                        if tool:
                            matches = fnmatchcase(base + tool, rule)
                            partial = False
                        else:
                            matches = rule in {"*", "mcp__*", base + "*"}
                            partial = not matches and rule.startswith(base)
                        if matches or partial:
                            choices.append(
                                Approval(
                                    "unknown" if partial else state,
                                    f"permissions.{action}"
                                    + (" (tool inventory required)" if partial else ""),
                                    path,
                                    self.source.line(*scope, "permissions", action, i),
                                )
                            )
        return decide(*choices)


def decide(*choices: Approval) -> Approval:
    """A specific restriction wins. Partial settings prevent blanket auto-approval."""
    order = {"blocked": 0, "manual": 1, "unknown": 2, "auto": 3}
    return min((c for c in choices if c.file), key=lambda c: order[c.state], default=Approval())
