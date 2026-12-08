"""Human-friendly terminal output."""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
from typing import List

from .. import __version__
from ..models import Finding, Severity, short_path
from ..util import clean

RESET = "\033[0m"
STYLES = {
    "bold": "\033[1m", "dim": "\033[2m", "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m", "white": "\033[37m",
    "bg_red": "\033[41;97;1m", "bg_magenta": "\033[45;97;1m", "bg_yellow": "\033[43;30;1m",
    "bg_blue": "\033[44;97;1m", "bg_grey": "\033[100;97m", "bg_green": "\033[42;30;1m",
}
SEV_STYLE = {
    Severity.CRITICAL: "bg_magenta", Severity.HIGH: "bg_red", Severity.MEDIUM: "bg_yellow",
    Severity.LOW: "bg_blue", Severity.INFO: "bg_grey",
}
GRADE_STYLE = {"A": "bg_green", "B": "bg_green", "C": "bg_yellow", "D": "bg_red", "F": "bg_magenta"}


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR") or os.environ.get("CLICOLOR_FORCE"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


class _Painter:
    def __init__(self, color: bool):
        self.color = color

    def __call__(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        return "".join(STYLES[s] for s in styles) + text + RESET


def _badge(p: _Painter, sev: Severity) -> str:
    label = f" {sev.name:<8} "
    return p(label, SEV_STYLE[sev]) if p.color else f"[{sev.name}]".ljust(11)


def render_terminal(result, color: bool = False, min_severity: Severity = Severity.LOW,
                    verbose: bool = False) -> str:
    p = _Painter(color)
    width = max(60, min(shutil.get_terminal_size((100, 20)).columns, 110))
    inv = result.inventory
    out: List[str] = []

    out.append("")
    out.append(p("  haris", "bold", "cyan") + p(f" {__version__}", "dim") +
               p("  ·  security scanner for MCP servers & agent skills", "dim"))
    out.append("")
    clients = clean(", ".join(sorted(inv.clients))) or "none found"
    stats = [f"{len(inv.servers)} MCP server{'s' if len(inv.servers) != 1 else ''}",
             f"{inv.skill_count} skill{'s' if inv.skill_count != 1 else ''}",
             f"{len(inv.docs)} instruction file{'s' if len(inv.docs) != 1 else ''}",
             f"{len(inv.scripts)} script{'s' if len(inv.scripts) != 1 else ''}"]
    out.append("  " + p("Scanned ", "dim") + " · ".join(stats))
    out.append("  " + p("Clients ", "dim") + clients)
    if result.probes:
        ok = sum(1 for r in result.probes if r.ok)
        tools = sum(len(r.tools) for r in result.probes if r.ok)
        out.append("  " + p("Probed  ", "dim") + f"{ok}/{len(result.probes)} servers · {tools} live tools read")
    out.append("")

    shown = [f for f in result.findings if f.severity >= min_severity]
    if not shown:
        out.append("  " + p("✓ No problems found.", "green", "bold"))
    current_target = None
    for f in shown:
        if f.target != current_target:
            current_target = f.target
            out.append("  " + p("▸ " + clean(f.target), "bold"))
        out += _finding(p, f, width, verbose)
    hidden = len(result.findings) - len(shown)

    out.append("  " + p("─" * (width - 4), "dim"))
    counts = result.counts()
    parts = []
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        n = counts[sev]
        style = {Severity.CRITICAL: "magenta", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "blue"}[sev]
        parts.append(p(f"{n} {sev.label}", style, "bold") if n else p(f"0 {sev.label}", "dim"))
    grade = result.grade
    out.append(f"  {p(f' {grade} ', GRADE_STYLE[grade]) if color else '[' + grade + ']'}  "
               f"{p('score', 'dim')} {result.score}/100   " + "  ".join(parts))
    notes = []
    if hidden:
        notes.append(f"{hidden} lower-severity finding(s) hidden (use --min-severity info)")
    if result.suppressed:
        notes.append(f"{result.suppressed} ignored by your rules")
    hidden_by_folder = sum(result.folder_suppressed.values())
    if hidden_by_folder:
        worst = max(result.folder_suppressed)
        out.append("  " + p(f"⚠ A .harisignore inside the scanned folder hid {hidden_by_folder} finding(s), "
                            f"up to {worst.label}. If you did not write it, re-run with --no-ignore-file.",
                            "yellow", "bold"))
    if not result.probes and inv.servers:
        notes.append("add --probe to read live tool definitions and catch rug pulls")
    for n in notes:
        out.append("  " + p("· " + n, "dim"))
    for e in inv.errors[:5]:
        out.append("  " + p("! " + clean(e), "yellow"))
    out.append("")
    return "\n".join(out)


def _finding(p: _Painter, f: Finding, width: int, verbose: bool) -> List[str]:
    lines = []
    head = f"    {_badge(p, f.severity)} {p(f.rule_id, 'dim')}  {p(f.title, 'bold')}"
    lines.append(head)
    indent = " " * 6
    wrap = textwrap.TextWrapper(width=width - 2, initial_indent=indent, subsequent_indent=indent,
                                break_long_words=True, break_on_hyphens=False)
    lines += wrap.wrap(clean(f.message))
    if f.evidence:
        ev = clean(f.evidence)
        ev_lines = ev.splitlines() or [ev]
        for i, l in enumerate(ev_lines[:8]):
            label = "found  " if i == 0 else "       "
            text = l if len(l) <= width - 16 else l[: width - 17] + "…"
            style = "red" if l.startswith("+") else "green" if l.startswith("-") else "white"
            lines.append(indent + p(label, "dim") + p(text, style))
    if str(f.location):
        lines.append(indent + p("where  ", "dim") + p(clean(short_path(str(f.location))), "cyan"))
    if f.fix:
        fix_wrap = textwrap.TextWrapper(width=width - 2, initial_indent=indent + "fix    ",
                                        subsequent_indent=indent + "       ")
        for i, l in enumerate(fix_wrap.wrap(f.fix)):
            lines.append(p(l, "green") if i else indent + p("fix    ", "dim") + p(l[len(indent) + 7:], "green"))
    lines.append("")
    return lines


def render_inventory(inv, color: bool = False) -> str:
    p = _Painter(color)
    out = ["", p("  Clients", "bold")]
    if not inv.clients:
        out.append("    (none found)")
    for client, paths in sorted(inv.clients.items()):
        for path in paths:
            out.append(f"    {client:<20} {p(clean(short_path(path)), 'cyan')}")
    out += ["", p("  MCP servers", "bold")]
    if not inv.servers:
        out.append("    (none found)")
    for s in inv.servers:
        flag = p(" (disabled)", "dim") if s.disabled else ""
        out.append(f"    {clean(s.display):<40} {p(clean(s.command_line())[:70], 'dim')}{flag}")
    skills = sorted({d.owner for d in inv.docs if d.kind == "skill"})
    out += ["", p("  Skills", "bold")]
    out += [f"    {clean(s)}" for s in skills] or ["    (none found)"]
    others = [d for d in inv.docs if d.kind != "skill"]
    if others:
        out += ["", p("  Instruction files", "bold")]
        out += [f"    {d.kind:<14} {p(clean(short_path(d.path)), 'cyan')}" for d in others]
    out.append("")
    return "\n".join(out)
