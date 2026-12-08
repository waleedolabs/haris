"""Command-line interface: `haris scan`, `haris pin`, `haris list`, `haris rules`."""

from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path
from typing import List, Optional

from . import __version__, lockfile, rules
from .discovery import discover
from .models import Severity
from .report import render_agent, render_hook, render_json, render_markdown, render_sarif, render_terminal
from .report.terminal import render_inventory, use_color
from .scanner import Options, load_ignore_file, probe_all, run

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

EPILOG = textwrap.dedent("""\
    examples:
      haris                          scan everything on this machine
      haris scan ./some-skill        check a skill or repo before you install it
      haris scan . --no-user         scan only this project (good for CI)
      haris scan --probe             also start servers and read their live tools
      haris pin                      record tool definitions; later scans flag changes
      haris scan --format sarif -o haris.sarif --fail-on high
""")


def _add_scan_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="*", type=Path,
                   help="project folders, skill folders or config files to scan (default: this machine + current folder)")
    p.add_argument("--no-user", action="store_true", help="do not scan configs in your home folder")
    p.add_argument("--probe", action="store_true",
                   help="start each server (as your AI client would) and inspect its live tool definitions")
    p.add_argument("--trust-project", action="store_true",
                   help="with --probe: also start servers defined inside the scanned folders (runs their code!)")
    p.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for each probed server (default 20)")
    p.add_argument("--lock", type=Path, default=None, help="lockfile path (default ~/.haris/haris.lock.json)")
    p.add_argument("--claude", action="store_true",
                   help="only check what Claude Desktop and Claude Code load (their servers, plugins, skills, CLAUDE.md)")
    p.add_argument("-f", "--format", choices=("text", "json", "sarif", "markdown", "agent"), default="text",
                   help="agent = safe for an AI agent to read (withholds quoted text from scanned files)")
    p.add_argument("-o", "--output", type=Path, help="write the report to a file")
    p.add_argument("--min-severity", default="low", help="hide findings below this level in text output (default low)")
    p.add_argument("--fail-on", default="high",
                   help="exit with code 1 if any finding is at or above this level (default high; 'never' to disable)")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE[:GLOB]",
                   help="ignore a rule (e.g. HS104) or a rule for matching targets/paths (e.g. HC201:*github*)")
    p.add_argument("--no-ignore-file", action="store_true",
                   help="do not apply .harisignore files found inside the scanned folders")
    p.add_argument("--skip-disabled", action="store_true", help="do not probe servers marked disabled")
    p.add_argument("--no-color", action="store_true", help="plain output")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="haris",
        description="Haris (حارس) — find malicious, vulnerable and poisoned MCP servers and agent skills.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EPILOG)
    parser.add_argument("--version", action="version", version=f"haris {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan for problems (default)", formatter_class=argparse.RawDescriptionHelpFormatter,
                          epilog=EPILOG)
    _add_scan_args(scan)

    pin = sub.add_parser("pin", help="probe servers and record their tool definitions in the lockfile")
    pin.add_argument("paths", nargs="*", type=Path)
    pin.add_argument("--no-user", action="store_true")
    pin.add_argument("--claude", action="store_true", help="only Claude Desktop and Claude Code servers")
    pin.add_argument("--timeout", type=float, default=20.0)
    pin.add_argument("--trust-project", action="store_true",
                     help="also start servers defined inside the given folders (runs their code!)")
    pin.add_argument("--lock", type=Path, default=None)
    pin.add_argument("--no-color", action="store_true")

    ls = sub.add_parser("list", help="show what Haris found, without checking it")
    ls.add_argument("paths", nargs="*", type=Path)
    ls.add_argument("--no-user", action="store_true")
    ls.add_argument("--claude", action="store_true", help="only what Claude Desktop and Claude Code load")
    ls.add_argument("--no-color", action="store_true")

    hk = sub.add_parser("hook", help="Claude Code SessionStart hook: quick Claude-only check, silent when clean")
    hk.add_argument("--project", type=Path, default=None, help="project folder (default $CLAUDE_PROJECT_DIR or cwd)")

    rl = sub.add_parser("rules", help="list every rule, or explain one (haris rules HT301)")
    rl.add_argument("rule", nargs="?")
    return parser


def _targets(paths: List[Path], no_user: bool) -> tuple:
    """Explicit paths scan only what was asked; no paths means this machine + current folder."""
    if paths:
        return paths, False
    cwd = Path.cwd().resolve()
    if not no_user and cwd == Path.home().resolve():
        return [], True  # the home folder is already covered by the user scan
    return [cwd], not no_user


def _err(msg: str) -> None:
    sys.stderr.write(f"haris: {msg}\n")


def cmd_scan(a: argparse.Namespace) -> int:
    try:
        min_sev = Severity.parse(a.min_severity)
        fail_on = None if a.fail_on.lower() == "never" else Severity.parse(a.fail_on)
    except ValueError as exc:
        _err(str(exc))
        return EXIT_ERROR
    paths, include_user = _targets(a.paths, a.no_user)
    color = use_color(sys.stdout) and not a.no_color and not a.output and a.format == "text"
    progress = None
    if not a.quiet and sys.stderr.isatty() and a.format == "text":
        progress = lambda m: sys.stderr.write(f"\r\033[2K  … {m}") or sys.stderr.flush()  # noqa: E731
    if a.probe and not a.quiet:
        sys.stderr.write("  note: --probe starts each configured server, exactly as your AI client would.\n")
    inv = discover(paths, include_user, only_claude=a.claude)
    ignore = list(a.ignore) + load_ignore_file([Path.home() / ".haris" / "ignore"])
    folder_ignore = [] if a.no_ignore_file else load_ignore_file([p for p in paths if p.is_dir()])
    opts = Options(probe=a.probe, probe_timeout=a.timeout, lock_path=a.lock, ignore=ignore, folder_ignore=folder_ignore,
                   include_disabled=not a.skip_disabled, trust_project=a.trust_project, progress=progress)
    result = run(inv, opts)
    if progress:
        sys.stderr.write("\r\033[2K")
    if a.format == "json":
        text = render_json(result)
    elif a.format == "sarif":
        text = render_sarif(result, Path.cwd())
    elif a.format == "markdown":
        text = render_markdown(result)
    elif a.format == "agent":
        text = render_agent(result)
    else:
        text = render_terminal(result, color=color, min_severity=min_sev)
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(text + ("\n" if not text.endswith("\n") else ""), "utf-8")
        if not a.quiet:
            sys.stderr.write(f"haris: report written to {a.output} (grade {result.grade}, "
                             f"{len(result.findings)} finding(s))\n")
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))
    worst = result.max_severity()
    if fail_on is not None and worst is not None and worst >= fail_on:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_pin(a: argparse.Namespace) -> int:
    paths, include_user = _targets(a.paths, a.no_user)
    inv = discover(paths, include_user, only_claude=a.claude)
    servers = [s for s in inv.servers if a.trust_project or not s.from_scanned_folder]
    held = len(inv.servers) - len(servers)
    if held:
        sys.stderr.write(f"  skipping {held} server(s) defined inside the scanned folder (use --trust-project)\n")
    if not servers:
        _err("no MCP servers to pin")
        return EXIT_ERROR
    sys.stderr.write(f"  probing {len(servers)} server(s)…\n")
    results = probe_all(servers, a.timeout)
    lock_path = a.lock or lockfile.default_lock_path()
    count = lockfile.pin(results, lock_path)
    for r in results:
        status = f"{len(r.tools)} tools" if r.ok else f"skipped ({r.error})"
        sys.stdout.write(f"  {'✓' if r.ok else '✗'} {r.server.display:<40} {status}\n")
    sys.stdout.write(f"\n  pinned {count} server(s) → {lock_path}\n"
                     "  run `haris scan --probe` any time to detect changed tools.\n")
    return EXIT_OK if count else EXIT_ERROR


def cmd_list(a: argparse.Namespace) -> int:
    paths, include_user = _targets(a.paths, a.no_user)
    inv = discover(paths, include_user, only_claude=a.claude)
    sys.stdout.write(render_inventory(inv, color=use_color() and not a.no_color))
    return EXIT_OK


def cmd_hook(a: argparse.Namespace) -> int:
    """Never blocks or breaks the session: any error is swallowed and the hook stays silent."""
    import os
    try:
        try:
            sys.stdin.close()  # the hook's JSON input is not needed
        except Exception:  # noqa: BLE001
            pass
        project = a.project or Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path.cwd())
        paths = [project] if project.resolve() != Path.home().resolve() else []
        inv = discover(paths, include_user=True, only_claude=True)
        result = run(inv, Options(ignore=load_ignore_file([Path.home() / ".haris" / "ignore"])))
        out = render_hook(result)
        if out:
            sys.stdout.write(out + "\n")
    except Exception:  # noqa: BLE001
        pass
    return EXIT_OK


def cmd_rules(a: argparse.Namespace) -> int:
    if a.rule:
        r = rules.RULES.get(a.rule.upper())
        if not r:
            _err(f"unknown rule {a.rule}")
            return EXIT_ERROR
        sys.stdout.write(f"{r.id}  [{r.severity.label}]  {r.title}\n\n"
                         + textwrap.fill(r.description, 88) + "\n\nFix: " + textwrap.fill(r.fix, 88) + "\n")
        return EXIT_OK
    for r in rules.RULES.values():
        sys.stdout.write(f"{r.id}  {r.severity.label:<8}  {r.title}\n")
    return EXIT_OK


def _setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    if sys.platform == "win32":  # turn on ANSI colours in the Windows console
        import os
        os.system("")


def main(argv: Optional[List[str]] = None) -> int:
    _setup_console()
    argv = list(sys.argv[1:] if argv is None else argv)
    known = {"scan", "pin", "list", "rules", "hook", "-h", "--help", "--version"}
    if not argv or argv[0] not in known:
        argv = ["scan"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        handler = {"scan": cmd_scan, "pin": cmd_pin, "list": cmd_list, "rules": cmd_rules,
                   "hook": cmd_hook}[args.command]
        return handler(args)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
