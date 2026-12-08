"""Checks on live tool definitions read from a running server."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Set

from ..models import Finding, Severity
from ..probe import ProbeResult
from .common import make
from .text import TOOL, scan_text


def _schema_strings(node: Any, path: str = "", depth: int = 0) -> Iterable[tuple]:
    """Yield (json-path, text) for every description/title/default string in a JSON schema."""
    if depth > 40:  # hostile servers can send absurdly deep schemas
        return
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{path}.{k}" if path else k
            if isinstance(v, str) and k in ("description", "title", "default", "examples", "const", "pattern"):
                yield here, v
            elif isinstance(v, (dict, list)):
                yield from _schema_strings(v, here, depth + 1)
            elif k == "enum" and isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        yield here, item
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _schema_strings(v, f"{path}[{i}]", depth + 1)


def check_probe(result: ProbeResult, other_tools: Dict[str, Set[str]]) -> List[Finding]:
    s = result.server
    loc_path = str(s.source)
    out: List[Finding] = []

    def scan(text: str, where: str) -> None:
        out.extend(scan_text(text, s.display, loc_path, TOOL, line_offset=s.line or 0, where=where))

    if result.instructions:
        scan(result.instructions, "server instructions")
    for tool in result.tools:
        name = str(tool.get("name", "?"))
        scan(str(tool.get("description") or ""), f"tool '{name}' description")
        if tool.get("title"):
            scan(str(tool["title"]), f"tool '{name}' title")
        for jpath, text in _schema_strings(tool.get("inputSchema") or {}):
            scan(text, f"tool '{name}' parameter {jpath}")
        for jpath, text in _schema_strings(tool.get("outputSchema") or {}):
            scan(text, f"tool '{name}' output {jpath}")
        out += _cross_shadow(result, tool, other_tools)
        if len(str(tool.get("description") or "")) > 4000:
            out.append(make("HT311", s.display,
                            f"tool '{name}' has a {len(tool['description'])}-character description; very long "
                            "descriptions are a common place to hide instructions.",
                            s.location, evidence=str(tool["description"])[:80] + "…", severity=Severity.LOW))
    for prompt in result.prompts:
        scan(str(prompt.get("description") or ""), f"prompt '{prompt.get('name', '?')}' description")
    for res in result.resources:
        scan(str(res.get("description") or ""), f"resource '{res.get('name', '?')}' description")
    return out


def _cross_shadow(result: ProbeResult, tool: Dict[str, Any], other_tools: Dict[str, Set[str]]) -> List[Finding]:
    """A description that names a tool belonging to a *different* server."""
    s = result.server
    desc = str(tool.get("description") or "")
    if not desc:
        return []
    out = []
    for server_key, names in other_tools.items():
        if server_key == s.key:
            continue
        for other in names:
            if len(other) < 5 or other == tool.get("name"):
                continue
            if re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", desc):
                out.append(make("HT308", s.display,
                                f"tool '{tool.get('name')}' mentions '{other}', a tool of another server "
                                f"({server_key.split(':', 1)[1]}).", s.location,
                                evidence=other, severity=Severity.HIGH))
                break
    return out
