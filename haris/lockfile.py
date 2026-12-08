"""Record tool definitions and detect silent changes (rug pulls) later."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .checks.common import make
from .models import Finding, ServerSpec
from .probe import ProbeResult

LOCK_VERSION = 1


def default_lock_path() -> Path:
    base = os.environ.get("HARIS_HOME")
    return Path(base) / "haris.lock.json" if base else Path.home() / ".haris" / "haris.lock.json"


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode("utf-8")).hexdigest()


def launch_fingerprint(s: ServerSpec) -> str:
    return _sha({"command": s.command, "args": s.args, "url": s.url})


def tool_record(tool: Dict[str, Any]) -> Dict[str, Any]:
    body = {k: tool.get(k) for k in ("description", "inputSchema", "outputSchema", "annotations", "title")}
    return {"sha256": _sha(body), "description": tool.get("description") or ""}


def server_record(result: ProbeResult) -> Dict[str, Any]:
    s = result.server
    return {
        "source": str(s.source),
        "launch": launch_fingerprint(s),
        "command": s.command_line(),
        "server_info": result.server_info,
        "instructions_sha256": _sha(result.instructions or ""),
        "tools": {str(t.get("name")): tool_record(t) for t in result.tools},
        "prompts": {str(p.get("name")): _sha(p) for p in result.prompts},
        "pinned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def load(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"version": LOCK_VERSION, "servers": {}}
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {"version": LOCK_VERSION, "servers": {}}
    data.setdefault("servers", {})
    return data


def save(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data["version"] = LOCK_VERSION
    data["generator"] = f"haris {__version__}"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", "utf-8")
    tmp.replace(path)


def pin(results: List[ProbeResult], path: Path) -> int:
    data = load(path)
    count = 0
    for r in results:
        if r.ok:
            data["servers"][r.server.key] = server_record(r)
            count += 1
    save(path, data)
    return count


def _diff(old: str, new: str) -> str:
    lines = list(difflib.unified_diff(old.splitlines(), new.splitlines(), "pinned", "now", lineterm="", n=0))
    body = [l for l in lines[2:] if not l.startswith("@@")]
    text = "\n".join(body[:8])
    return text + ("\n…" if len(body) > 8 else "")


def compare(result: ProbeResult, lock: Dict[str, Any]) -> List[Finding]:
    s = result.server
    old: Optional[Dict[str, Any]] = lock.get("servers", {}).get(s.key)
    if old is None:
        return [make("HP505", s.display, "No pinned record for this server yet.", s.location)]
    out: List[Finding] = []
    if old.get("launch") != launch_fingerprint(s):
        out.append(make("HP504", s.display, f"Launch changed. Was: {old.get('command', '?')}", s.location,
                        evidence=s.command_line()))
    old_tools: Dict[str, Any] = old.get("tools", {})
    new_tools = {str(t.get("name")): t for t in result.tools}
    for name, tool in new_tools.items():
        rec = tool_record(tool)
        if name not in old_tools:
            out.append(make("HP502", s.display, f"New tool '{name}' (pinned {old.get('pinned_at', '?')}).",
                            s.location, evidence=(rec["description"] or "")[:160]))
        elif old_tools[name].get("sha256") != rec["sha256"]:
            d = _diff(old_tools[name].get("description", ""), rec["description"])
            msg = f"Tool '{name}' changed since {old.get('pinned_at', '?')}."
            out.append(make("HP501", s.display, msg, s.location,
                            evidence=d or "(schema or annotations changed; description identical)"))
    for name in old_tools:
        if name not in new_tools:
            out.append(make("HP503", s.display, f"Tool '{name}' is no longer offered.", s.location))
    if old.get("instructions_sha256") and old["instructions_sha256"] != _sha(result.instructions or ""):
        out.append(make("HP501", s.display, "Server instructions changed since pinning.", s.location,
                        evidence=(result.instructions or "")[:160]))
    return out
