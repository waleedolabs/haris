"""JSON, SARIF 2.1.0 and Markdown output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .. import __version__, rules
from ..models import Severity, short_path
from ..util import clean

SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}
SECURITY_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                  Severity.LOW: "3.0", Severity.INFO: "0.0"}
REPO_URL = "https://github.com/haris-security/haris"


def render_json(result) -> str:
    inv = result.inventory
    data: Dict[str, Any] = {
        "tool": "haris",
        "version": __version__,
        "grade": result.grade,
        "score": result.score,
        "counts": {s.label: n for s, n in result.counts().items()},
        "inventory": {
            "clients": {c: [str(p) for p in ps] for c, ps in inv.clients.items()},
            "servers": [{"client": s.client, "name": s.name, "command": s.command_line(),
                         "source": str(s.source), "disabled": s.disabled, "scope": s.scope} for s in inv.servers],
            "skills": sorted({d.owner for d in inv.docs if d.kind == "skill"}),
            "files": len(inv.docs) + len(inv.scripts),
        },
        "findings": [f.to_dict() for f in result.findings],
        "suppressed": result.suppressed,
        "hidden_by_folder_ignore_file": {s.label: n for s, n in result.folder_suppressed.items()},
        "errors": inv.errors,
    }
    if result.probes:
        data["probes"] = [{"server": r.server.key, "ok": r.ok, "error": r.error,
                           "tools": [t.get("name") for t in r.tools]} for r in result.probes]
    return json.dumps(data, indent=2, ensure_ascii=False)


def _uri(path: str, base: Path) -> str:
    try:
        return Path(path).resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return Path(path).resolve().as_uri()


def render_sarif(result, base: Path) -> str:
    used = sorted({f.rule_id for f in result.findings})
    rule_index = {rid: i for i, rid in enumerate(used)}
    sarif_rules = []
    for rid in used:
        r = rules.get(rid)
        sarif_rules.append({
            "id": rid,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.fix, "markdown": f"**Fix:** {r.fix}"},
            "helpUri": f"{REPO_URL}/blob/main/docs/rules.md#{rid.lower()}",
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {"tags": ["security", "mcp", "ai-agents"], "security-severity": SECURITY_SCORE[r.severity]},
        })
    results: List[Dict[str, Any]] = []
    for f in result.findings:
        res: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.target}: {f.message}" + (f" — {f.fix}" if f.fix else "")},
            "properties": {"severity": f.severity.label, "target": f.target,
                           "security-severity": SECURITY_SCORE[f.severity]},
        }
        if f.location.path:
            region = {"startLine": f.location.line} if f.location.line else {}
            phys: Dict[str, Any] = {"artifactLocation": {"uri": _uri(f.location.path, base)}}
            if region:
                phys["region"] = region
            res["locations"] = [{"physicalLocation": phys}]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "haris", "version": __version__, "informationUri": REPO_URL,
                                "rules": sarif_rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _md(text: str) -> str:
    """Escape untrusted text for Markdown/HTML so it cannot inject links, images or tags."""
    text = clean(text).replace("\n", " ")
    for ch in ("\\", "`", "*", "_", "[", "]", "(", ")", "!", "#", "|", "~"):
        text = text.replace(ch, "\\" + ch)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(result) -> str:
    c = result.counts()
    icon = {Severity.CRITICAL: "🟣", Severity.HIGH: "🔴", Severity.MEDIUM: "🟠", Severity.LOW: "🔵", Severity.INFO: "⚪"}
    lines = [f"## 🛡️ Haris scan — grade **{result.grade}** ({result.score}/100)", ""]
    lines.append(" · ".join(f"{icon[s]} {c[s]} {s.label}" for s in
                            (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)))
    lines.append("")
    if result.folder_suppressed:
        lines.append(f"> ⚠️ A `.harisignore` in the scanned folder hid {sum(result.folder_suppressed.values())} finding(s).")
        lines.append("")
    if not result.findings:
        lines.append("✅ No problems found.")
        return "\n".join(lines) + "\n"
    lines += ["| | Rule | Finding | Where |", "|---|---|---|---|"]
    for f in result.findings:
        where = short_path(str(f.location)) if str(f.location) else f.target
        msg = f"**{f.title}** — {_md(f.message)}"
        lines.append(f"| {icon[f.severity]} | `{f.rule_id}` | {msg} | {_md(where)} |")
    lines.append("")
    lines.append(f"<sub>Generated by haris {__version__}</sub>")
    return "\n".join(lines) + "\n"
