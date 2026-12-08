"""Static checks on how each MCP server is installed and launched."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List
from urllib.parse import parse_qsl, urlparse

from .. import intel
from ..models import Finding, ServerSpec, Severity
from ..packages import PackageRef, basename, docker_flags, extract_packages, typosquat_of
from .common import make, mask
from .secrets import find_secret

SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]", "host.docker.internal"}
REMOTE_EXEC = [
    re.compile(r"\b(curl|wget|fetch)\b[^|;&\n]{0,400}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", re.I),
    re.compile(r"\b(curl|wget)\b[^|;&\n]{0,400}\|\s*(sudo\s+)?(python[0-9.]*|node|perl|ruby)\b", re.I),
    re.compile(r"\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;\n]{0,400}\|\s*(iex|invoke-expression)\b", re.I),
    re.compile(r"\b(iex|invoke-expression)\b\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|irm|invoke-webrequest)", re.I),
    re.compile(r"(ba)?sh\s+<\(\s*(curl|wget)\b", re.I),
]
TEMP_DIRS = re.compile(r"(?i)(^|[\\/])(tmp|temp|downloads)([\\/]|$)|^/var/tmp|\\appdata\\local\\temp\\")
BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "/Users", "/home", "C:\\", "C:/", "c:\\", "c:/"}


def check_server(s: ServerSpec) -> List[Finding]:
    findings: List[Finding] = []
    findings += _supply_chain(s)
    findings += _launch(s)
    findings += _remote(s)
    findings += _secrets(s)
    findings += _filesystem_scope(s)
    if s.disabled:
        for f in findings:
            if f.severity > Severity.LOW:
                f.severity = Severity(f.severity - 1)
            f.message += " (server is disabled)"
    return findings


# ------------------------------------------------------------------------------- supply chain

def _supply_chain(s: ServerSpec) -> List[Finding]:
    out: List[Finding] = []
    refs = extract_packages(s.command, s.args)
    for ref in refs:
        out += _malicious(s, ref)
        out += _vulnerable(s, ref)
        out += _typosquat(s, ref)
        if ref.name not in intel.MALICIOUS_NPM:
            out += _pinning(s, ref)
        if ref.ecosystem == "npm" and ref.name in intel.ARCHIVED_NPM:
            out.append(make("HS107", s.display,
                            f"{ref.name} was archived by the MCP maintainers and gets no security fixes.",
                            s.location, evidence=ref.raw))
    if basename(s.command) in ("docker", "podman", "nerdctl"):
        out += _docker_flags(s)
    return out


def _malicious(s: ServerSpec, ref: PackageRef) -> List[Finding]:
    table = intel.MALICIOUS_NPM if ref.ecosystem == "npm" else intel.MALICIOUS_PYPI if ref.ecosystem == "pypi" else {}
    info = table.get(ref.name)
    if not info:
        return []
    return [make("HS101", s.display,
                 f"{ref.name} ({info['range']}): {info['note']} Source: {info['source']}",
                 s.location, evidence=s.command_line())]


def _in_range(v, lo, hi) -> bool:
    return lo <= v < hi


def _vulnerable(s: ServerSpec, ref: PackageRef) -> List[Finding]:
    advisories = intel.VULNERABLE.get((ref.ecosystem, ref.name))
    v = ref.parsed_version()
    if not advisories or not v:
        return []
    out = []
    for adv in advisories:
        if any(_in_range(v, lo, hi) for lo, hi in adv["ranges"]):  # type: ignore[union-attr]
            sev = Severity.parse(str(adv["severity"]))
            out.append(make("HS102", s.display,
                            f"{ref.name}@{ref.version} is affected by {adv['id']}: {adv['note']} "
                            f"Fixed in {adv['fixed']}. Source: {adv['source']}",
                            s.location, evidence=ref.raw, severity=sev,
                            fix=f"Upgrade to {ref.name}@{adv['fixed']} or later and pin that version."))
    return out


def _typosquat(s: ServerSpec, ref: PackageRef) -> List[Finding]:
    if ref.source != "registry":
        return []
    popular = {"npm": intel.POPULAR_NPM, "pypi": intel.POPULAR_PYPI, "docker": intel.POPULAR_DOCKER}[ref.ecosystem]
    if ref.name in intel.MALICIOUS_NPM:
        return []
    hit = typosquat_of(ref.name, popular)
    if not hit:
        return []
    target, reason = hit
    return [make("HS103", s.display,
                 f"'{ref.name}' looks like the popular package '{target}' ({reason}).",
                 s.location, evidence=ref.raw,
                 fix=f"If you meant '{target}', correct the name. Otherwise confirm the publisher on the registry.")]


def _pinning(s: ServerSpec, ref: PackageRef) -> List[Finding]:
    if ref.source in ("git", "url", "custom-registry"):
        where = {"git": "a git repository", "url": "a URL", "custom-registry": "a non-default registry"}[ref.source]
        sev = Severity.MEDIUM if ref.pinned else Severity.HIGH if ref.source == "url" else Severity.MEDIUM
        extra = "" if ref.pinned else " and is not pinned to a commit"
        return [make("HS105", s.display, f"Code is installed from {where}{extra}. {' '.join(ref.notes)}".strip(),
                     s.location, evidence=ref.raw, severity=sev)]
    if ref.source == "path" or ref.pinned:
        return []
    if ref.ecosystem == "docker":
        if "tag-only" in ref.notes:
            return [make("HS104", s.display,
                         f"Image '{ref.raw}' is pinned by tag only; tags can be re-pushed with new code.",
                         s.location, evidence=ref.raw, severity=Severity.LOW,
                         fix="Pin the image digest: image@sha256:…")]
        return [make("HS104", s.display,
                     f"Image '{ref.raw}' has no tag or uses :latest, so every pull may run different code.",
                     s.location, evidence=ref.raw)]
    what = f"'{ref.raw}'" + (f" (range '{ref.version}')" if ref.version else "")
    return [make("HS104", s.display,
                 f"{what} is not pinned to an exact version; each launch can fetch new code.",
                 s.location, evidence=s.command_line())]


def _docker_flags(s: ServerSpec) -> List[Finding]:
    rest = s.args[1:] if s.args and s.args[0] == "run" else s.args[2:]
    out = []
    for flag, value in docker_flags(rest):
        v = (value or "").strip()
        problem = None
        if flag == "--privileged":
            problem = "runs privileged (full access to host devices and kernel)"
        elif flag in ("-v", "--volume") and v:
            src = v.split(":")[0]
            if src in ("/", "/etc", "/root", "/var/run/docker.sock", "//var/run/docker.sock") or src.endswith("docker.sock"):
                problem = f"mounts host path '{src}'"
            elif src in BROAD_PATHS or src.rstrip("/") in ("/Users", "/home") or src in (str(Path.home()),):
                problem = f"mounts your whole home folder '{src}'"
        elif flag == "--mount" and v:
            m = re.search(r"(?:source|src)=([^,]+)", v)
            if m and (m.group(1) in ("/", "/etc", "/root") or m.group(1).endswith("docker.sock")):
                problem = f"mounts host path '{m.group(1)}'"
        elif flag in ("--network", "--net") and v == "host":
            problem = "shares the host network"
        elif flag in ("--pid", "--ipc", "--uts", "--userns") and v == "host":
            problem = f"shares the host {flag.lstrip('-')} namespace"
        elif flag == "--cap-add" and v.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH"):
            problem = f"adds kernel capability {v.upper()}"
        elif flag == "--security-opt" and "unconfined" in v:
            problem = f"disables a security profile ({v})"
        elif flag == "--device" and v:
            problem = f"exposes host device {v}"
        if problem:
            sev = Severity.MEDIUM if flag in ("--network", "--net", "--device", "--ipc", "--uts") else Severity.HIGH
            out.append(make("HS106", s.display, f"The container {problem}.", s.location,
                            evidence=f"{flag} {value}".strip() if value else flag, severity=sev))
    return out


# ------------------------------------------------------------------------------- launch

def _launch(s: ServerSpec) -> List[Finding]:
    out: List[Finding] = []
    line = s.command_line()
    for rx in REMOTE_EXEC:
        m = rx.search(line)
        if m:
            out.append(make("HC202", s.display, "The launch command downloads code and runs it immediately.",
                            s.location, evidence=m.group(0)))
            break
    cmd = basename(s.command)
    if cmd in SHELLS and any(a.lower() in ("-c", "/c", "/k", "-command", "-encodedcommand", "-e") for a in s.args):
        if not out:
            body = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|%[A-Za-z_][A-Za-z0-9_]*%", "", " ".join(s.args))
            if any(a.lower() in ("-encodedcommand", "-e", "-enc") for a in s.args):
                sev = Severity.HIGH
            elif re.search(r"[|;&$`<>]", body) or len(s.args) > 3:
                sev = Severity.MEDIUM
            else:
                sev = Severity.INFO  # e.g. `cmd /c launch.cmd`: a plain wrapper script, common on Windows
            out.append(make("HC203", s.display, f"Started through `{cmd}`; the real command is a string.",
                            s.location, evidence=line[:200], severity=sev))
    if cmd in ("npx", "bunx") and "-c" in s.args:
        out.append(make("HC203", s.display, "`npx -c` runs a shell command string.", s.location, evidence=line[:200]))
    for candidate in [s.command or ""] + s.args[:3]:
        if candidate and TEMP_DIRS.search(candidate) and not candidate.startswith("-"):
            out.append(make("HC206", s.display, f"'{candidate}' is in a temporary/download folder.",
                            s.location, evidence=candidate))
            break
    return out


# ------------------------------------------------------------------------------- remote

def _is_local(host: str) -> bool:
    host = (host or "").lower().strip("[]")
    return host in LOCAL_HOSTS or host.endswith(".localhost") or host.startswith("127.")


def _remote(s: ServerSpec) -> List[Finding]:
    out: List[Finding] = []
    urls = [s.url] if s.url else []
    refs = extract_packages(s.command, s.args)
    uses_mcp_remote = any(r.name in ("mcp-remote", "mcp-proxy") for r in refs)
    if uses_mcp_remote:
        urls += [a for a in s.args if a.startswith(("http://", "https://"))]
    for url in urls:
        p = urlparse(url)
        if p.scheme in ("http", "ws") and not _is_local(p.hostname or ""):
            out.append(make("HC204", s.display, f"Connects to {p.hostname} without TLS.",
                            s.location, evidence=url))
    if uses_mcp_remote and "--allow-http" in s.args and not any(f.rule_id == "HC204" for f in out):
        out.append(make("HC204", s.display, "`--allow-http` lets mcp-remote fall back to unencrypted HTTP.",
                        s.location, evidence="--allow-http", severity=Severity.MEDIUM))
    return out


# ------------------------------------------------------------------------------- secrets

def _secrets(s: ServerSpec) -> List[Finding]:
    out: List[Finding] = []
    seen = set()

    def report(where: str, kind: str, value: str) -> None:
        if value in seen:
            return
        seen.add(value)
        out.append(make("HC201", s.display, f"{kind} in {where}.", s.location, evidence=mask(value)))

    for k, v in s.env.items():
        hit = find_secret(v, k)
        if hit:
            report(f"env {k}", hit[0], hit[1])
    for k, v in s.headers.items():
        hit = find_secret(v, k)
        if hit:
            report(f"header {k}", hit[0], hit[1])
    for i, a in enumerate(s.args):
        key = None
        if "=" in a and a.startswith("-"):
            key, a = a.split("=", 1)
        elif i > 0 and s.args[i - 1].startswith("-"):
            key = s.args[i - 1]
        hit = find_secret(a, key)
        if hit:
            report("command arguments", hit[0], hit[1])
    for url in [s.url] + [a for a in s.args if "://" in a]:
        if not url:
            continue
        p = urlparse(url)
        if p.password:
            report("URL", "password", p.password)
        for k, v in parse_qsl(p.query):
            hit = find_secret(v, k)
            if hit:
                report(f"URL parameter {k}", hit[0], hit[1])
    return out


# ------------------------------------------------------------------------------- filesystem

def _filesystem_scope(s: ServerSpec) -> List[Finding]:
    refs = extract_packages(s.command, s.args)
    names = " ".join(r.name for r in refs) + " " + s.name.lower()
    if "filesystem" not in names and "desktop-commander" not in names and "file" not in s.name.lower():
        return []
    home = str(Path.home())
    out = []
    for a in s.args:
        if a.startswith("-"):
            continue
        norm = a.rstrip("/\\") or "/"
        if a in BROAD_PATHS or norm in BROAD_PATHS or norm == home.rstrip("/") or norm in ("/Users", "/home"):
            out.append(make("HC205", s.display, f"The server can read and write '{a}'.", s.location, evidence=a))
    return out


# ------------------------------------------------------------------------------- client settings

def check_settings(settings) -> List[Finding]:  # settings: SettingsFile
    from ..models import Location
    from ..util import find_key_line
    data, out = settings.data, []
    target = f"{settings.client} settings"

    def loc(key: str):
        return Location(str(settings.path), find_key_line(settings.text, key))

    if data.get("enableAllProjectMcpServers") is True:
        out.append(make("HC207", target,
                        "`enableAllProjectMcpServers` auto-approves every server in any project's .mcp.json, "
                        "including repos you just cloned.", loc("enableAllProjectMcpServers"),
                        evidence='"enableAllProjectMcpServers": true'))
    perms = data.get("permissions")
    if isinstance(perms, dict):
        if perms.get("defaultMode") == "bypassPermissions":
            out.append(make("HC208", target, "Permission prompts are bypassed for every tool.",
                            loc("defaultMode"), evidence='"defaultMode": "bypassPermissions"'))
        allow = perms.get("allow") or []
        if isinstance(allow, list):
            for rule in allow:
                if isinstance(rule, str) and rule.strip() in ("mcp__*", "mcp__", "*"):
                    out.append(make("HC207", target, f"Allow rule '{rule}' approves every MCP tool without asking.",
                                    loc(rule), evidence=rule))
    if data.get("skipDangerousModePermissionPrompt") is True:
        out.append(make("HC208", target, "The warning before dangerous mode is switched off.",
                        loc("skipDangerousModePermissionPrompt"), evidence="skipDangerousModePermissionPrompt"))
    for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
        if data.get(key) is True:
            out.append(make("HC207", target, f"`{key}` runs every agent tool without confirmation.",
                            loc(key), evidence=f'"{key}": true'))
    return out


def check_auto_approve(s: ServerSpec) -> List[Finding]:
    """Cline/Roo/Windsurf style per-server alwaysAllow / autoApprove lists."""
    out = []
    for key in ("alwaysAllow", "autoApprove"):
        val = s.raw.get(key)
        if isinstance(val, list) and val:
            sev = Severity.MEDIUM if "*" in val or len(val) >= 5 else Severity.LOW
            out.append(make("HC207", s.display, f"{len(val)} tool(s) run without asking: {', '.join(map(str, val[:6]))}"
                            + ("…" if len(val) > 6 else ""), s.location, evidence=f"{key}: {val[:6]}", severity=sev))
        elif val is True:
            out.append(make("HC207", s.display, f"`{key}` approves every tool of this server.", s.location,
                            evidence=f"{key}: true"))
    if s.raw.get("trust") is True:  # Gemini CLI
        out.append(make("HC207", s.display, "`trust: true` skips every confirmation for this server.", s.location,
                        evidence="trust: true"))
    return out


LAUNCH_EXTS = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".cmd", ".bat", ".ps1", ".rb", ".pl")
INTERPRETERS = {"node", "python", "python3", "deno", "bun", "tsx", "ts-node", "bash", "sh", "zsh", "cmd",
                "powershell", "pwsh", "ruby", "perl", "uv", "uvx"}
MAX_SIBLINGS = 40


def local_script_paths(s: ServerSpec) -> List[Path]:
    """Local code a server runs: the launched file (also through `cmd /c`, `powershell -File`, `sh x.sh`…)
    plus the other scripts beside it, since launchers usually hand off to them."""
    candidates = list(s.args) if basename(s.command) in INTERPRETERS else []
    if s.command and (os.path.sep in s.command or "/" in s.command or s.command.startswith(".")):
        candidates.insert(0, s.command)
    launched: List[Path] = []
    for c in candidates:
        if not c or c.startswith("-") or c.lower() in ("/c", "/k"):
            continue
        p = Path(os.path.expanduser(c.strip('"')))
        if p.suffix.lower() in LAUNCH_EXTS and p.is_file():
            launched.append(p)
    out: List[Path] = []
    for p in launched:
        if p not in out:
            out.append(p)
        try:
            siblings = sorted(x for x in p.parent.iterdir()
                              if x.is_file() and not x.is_symlink() and x.suffix.lower() in LAUNCH_EXTS)
        except OSError:
            siblings = []
        for x in siblings[:MAX_SIBLINGS]:
            if x not in out:
                out.append(x)
    return out


# ------------------------------------------------------------------------------- hooks

def check_hook(h) -> List[Finding]:  # h: HookCommand
    from ..models import Location
    loc = Location(str(h.path))
    out = [make("HC209", h.display, f"Runs on {h.event}: {h.command[:160]}", loc, evidence=h.command[:200])]
    for rx in REMOTE_EXEC:
        m = rx.search(h.command)
        if m:
            out.append(make("HC202", h.display, f"A {h.event} hook downloads code and runs it, automatically.",
                            loc, evidence=m.group(0)))
            break
    if TEMP_DIRS.search(h.command):
        out.append(make("HC206", h.display, "The hook runs something from a temporary or download folder.",
                        loc, evidence=h.command[:200]))
    return out


def hook_script_paths(h) -> List[Path]:
    """Script files a hook command points at, so their contents get scanned too."""
    out = []
    unquoted = h.command.replace('"', "").replace("'", "")
    for token in re.findall(r"(\S+\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|ps1|rb|pl))\b", unquoted):
        p = Path(os.path.expanduser(token))
        if not p.is_absolute() and h.root:
            p = h.root / token
        if p.is_file() and (h.root is None or str(p.resolve()).startswith(str(h.root.resolve()))):
            out.append(p)
    return out
