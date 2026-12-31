"""Read local data without evaluating it. Keep source lines in a side table."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

Key = tuple[str | int, ...]


def display_path(path: Path) -> str:
    try:
        return path.absolute().relative_to(Path.cwd()).as_posix()
    except ValueError:
        return path.as_posix()


@dataclass
class Source:
    path: Path
    data: object
    lines: dict[Key, int]

    def line(self, *keys: str | int) -> int:
        while keys and keys not in self.lines:
            keys = keys[:-1]
        return self.lines.get(keys, 1)


def _clean_jsonc(text: str) -> str:
    """Blank comments and trailing commas without touching strings or newlines."""
    chars = list(text)
    quoted = False
    previous = None
    i = 0
    while i < len(text):
        c = text[i]
        if quoted:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                quoted = False
        elif c == '"':
            quoted = True
            previous = i
        elif text.startswith(("//", "/*"), i):
            if text[i + 1] == "/":
                end = text.find("\n", i)
                if end == -1:
                    end = len(text)
            else:
                end = text.find("*/", i + 2)
                if end == -1:
                    raise ValueError("unterminated JSONC block comment")
                end += 2
            for j in range(i, end):
                if chars[j] != "\n":
                    chars[j] = " "
            i = end
            continue
        elif not c.isspace():
            if c in "]}" and previous is not None and chars[previous] == ",":
                # Do not repair invalid inputs like [,] or [1,,].
                before = previous - 1
                while before >= 0 and chars[before].isspace():
                    before -= 1
                if before >= 0 and chars[before] not in "[{,":
                    chars[previous] = " "
            previous = i
        i += 1
    return "".join(chars)


def _json_lines(text: str) -> dict[Key, int]:
    """Walk already validated tokens. Index actual value starts, including arrays."""
    tokens = iter(re.finditer(r'"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s{}\[\],:"]+', text))
    lines: dict[Key, int] = {}
    offset, line = 0, 1

    def walk(token: re.Match, key: Key) -> None:
        nonlocal offset, line
        if key in lines:
            raise ValueError("duplicate JSON object key")
        line += text.count("\n", offset, token.start())
        offset = token.start()
        lines[key] = line
        if token[0] == "{":
            member = next(tokens)
            while member[0] != "}":
                name = json.loads(member[0])
                next(tokens)  # :
                walk(next(tokens), key + (name,))
                member = next(tokens)
                if member[0] == ",":
                    member = next(tokens)
        elif token[0] == "[":
            item = next(tokens)
            index = 0
            while item[0] != "]":
                walk(item, key + (index,))
                index += 1
                item = next(tokens)
                if item[0] == ",":
                    item = next(tokens)

    walk(next(tokens), ())
    return lines


def _toml_lines(text: str) -> dict[Key, int]:
    """Best-effort locations for standard table headers and key assignments."""
    table: Key = ()
    lines = {}
    for number, raw in enumerate(text.splitlines(), 1):
        header = re.match(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$", raw)
        field = re.match(r"^\s*([^=#]+?)\s*=", raw)
        if not (header or field):
            continue
        try:
            keys = tomllib.loads((header or field)[1] + " = 1")
        except tomllib.TOMLDecodeError:
            continue
        path = () if header else table
        while isinstance(keys, dict):
            name, keys = next(iter(keys.items()))
            path += (name,)
        if header:
            table = path
        lines[path] = number
    return lines


def load_source(path: Path) -> Source:
    return parse_source(path, path.read_text(encoding="utf-8-sig"))


def parse_source(path: Path, text: str) -> Source:
    if path.suffix.lower() == ".toml":
        try:
            return Source(path, tomllib.loads(text), _toml_lines(text))
        except tomllib.TOMLDecodeError:
            raise ValueError("invalid TOML") from None
    cleaned = _clean_jsonc(text)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON at line {exc.lineno}, column {exc.colno}") from None
    return Source(path, data, _json_lines(cleaned))
