"""Run every check over an inventory and produce a scored result."""

from __future__ import annotations

import fnmatch
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from . import lockfile
from .checks.common import make
from .checks.scripts import scan_script
from .checks.servers import (check_auto_approve, check_hook, check_server, check_settings,
                             hook_script_paths, local_script_paths)
from .checks.text import DOC, scan_text
from .checks.tools import check_probe
from .models import Finding, Inventory, ScriptFile, Severity
from .probe import ProbeResult, probe
from .util import read_text

WEIGHTS = {Severity.CRITICAL: 40, Severity.HIGH: 15, Severity.MEDIUM: 5, Severity.LOW: 1, Severity.INFO: 0}


@dataclass
class Options:
    probe: bool = False
    probe_timeout: float = 20.0
    lock_path: Optional[Path] = None
    ignore: List[str] = field(default_factory=list)  # from the command line / ~/.haris/ignore (trusted)
    folder_ignore: List[str] = field(default_factory=list)  # from .harisignore inside scanned folders (untrusted)
    include_disabled: bool = True
    trust_project: bool = False  # allow probing servers defined inside scanned folders
    progress: Optional[Callable[[str], None]] = None


@dataclass
class ScanResult:
    inventory: Inventory
    findings: List[Finding]
    probes: List[ProbeResult] = field(default_factory=list)
    suppressed: int = 0
    folder_suppressed: Dict[Severity, int] = field(default_factory=dict)

    def counts(self) -> Dict[Severity, int]:
        out = {s: 0 for s in Severity}
        for f in self.findings:
            out[f.severity] += 1
        return out

    @property
    def score(self) -> int:
        penalty = sum(WEIGHTS[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        c = self.counts()
        if c[Severity.CRITICAL]:
            return "F"
        score = self.score
        grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
        if c[Severity.HIGH] and grade in ("A", "B"):
            grade = "C"
        return grade

    def max_severity(self) -> Optional[Severity]:
        return max((f.severity for f in self.findings), default=None)


def _ignored(f: Finding, patterns: List[str]) -> bool:
    for p in patterns:
        p = p.strip()
        if not p or p.startswith("#"):
            continue
        rule, _, glob = p.partition(":")
        if rule and not rule.upper().startswith(("HS", "HC", "HT", "HK", "HP")):
            rule, glob = "", p
        if rule and not fnmatch.fnmatch(f.rule_id, rule.upper()):
            continue
        if not glob:
            return True
        subjects = [f.target, f.location.path or ""]
        if any(fnmatch.fnmatch(s, glob) or fnmatch.fnmatch(s, f"*{glob}*") for s in subjects):
            return True
    return False


def load_ignore_file(paths: List[Path]) -> List[str]:
    patterns: List[str] = []
    for p in paths:
        f = p / ".harisignore" if p.is_dir() else p
        if f.is_file():
            text = read_text(f) or ""
            patterns += [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    return patterns


def run(inv: Inventory, opts: Options) -> ScanResult:
    say = opts.progress or (lambda _m: None)
    findings: List[Finding] = []

    say(f"checking {len(inv.servers)} MCP server(s)")
    for s in inv.servers:
        findings += check_server(s)
        findings += check_auto_approve(s)
        for path in local_script_paths(s):
            if not any(sc.path == path for sc in inv.scripts):
                inv.scripts.append(ScriptFile(path, s.display, "server code"))
    for st in inv.settings:
        findings += check_settings(st)
    for h in inv.hooks:
        findings += check_hook(h)
        for path in hook_script_paths(h):
            if not any(sc.path == path for sc in inv.scripts):
                inv.scripts.append(ScriptFile(path, h.owner, "hook script"))

    say(f"reading {len(inv.docs)} instruction file(s)")
    for d in inv.docs:
        text = read_text(d.path)
        if text:
            findings += scan_text(text, d.display, str(d.path), DOC)

    say(f"inspecting {len(inv.scripts)} script(s)")
    for sc in inv.scripts:
        findings += scan_script(sc)

    probes: List[ProbeResult] = []
    if opts.probe:
        targets = [s for s in inv.servers if opts.include_disabled or not s.disabled]
        held = [s for s in targets if s.from_scanned_folder and not opts.trust_project]
        targets = [s for s in targets if s not in held]
        for s in held:
            findings.append(make("HP506", s.display, "Not probed: this server is defined inside the scanned folder, "
                                 "so starting it would run that folder's code. Add --trust-project if you trust it.",
                                 s.location))
        say(f"probing {len(targets)} server(s) for live tool definitions")
        probes = probe_all(targets, opts.probe_timeout)
        names: Dict[str, Set[str]] = {r.server.key: {str(t.get("name")) for t in r.tools} for r in probes if r.ok}
        lock = lockfile.load(opts.lock_path or lockfile.default_lock_path())
        for r in probes:
            if not r.ok:
                findings.append(make("HP506", r.server.display, f"Probe failed: {r.error}", r.server.location))
                continue
            findings += check_probe(r, names)
            findings += lockfile.compare(r, lock)

    # de-duplicate and apply ignores
    seen, unique = set(), []
    for f in findings:
        if f.key() not in seen:
            seen.add(f.key())
            unique.append(f)
    kept, folder_hidden = [], {}
    for f in unique:
        if _ignored(f, opts.ignore):
            continue
        # A .harisignore shipped inside a scanned folder may come from an attacker:
        # it can never hide critical findings, and anything it hides is reported.
        if f.severity < Severity.CRITICAL and _ignored(f, opts.folder_ignore):
            folder_hidden[f.severity] = folder_hidden.get(f.severity, 0) + 1
            continue
        kept.append(f)
    kept.sort(key=lambda f: (-f.severity, f.target, f.rule_id, f.location.line or 0))
    return ScanResult(inv, kept, probes, suppressed=len(unique) - len(kept) - sum(folder_hidden.values()),
                      folder_suppressed=folder_hidden)


def probe_all(servers, timeout: float) -> List[ProbeResult]:
    if not servers:
        return []
    with ThreadPoolExecutor(max_workers=min(6, len(servers))) as pool:
        return list(pool.map(lambda s: probe(s, timeout), servers))
