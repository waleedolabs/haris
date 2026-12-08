"""Find every MCP config, skill and agent-instruction file on the machine or in a project."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import Inventory, ScriptFile, ServerSpec, SettingsFile, TextDoc
from .util import find_key_line, is_within, load_json, read_text, walk_files

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts",
               ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php"}
DOC_EXTS = {".md", ".mdc", ".markdown", ".txt"}
MAX_SKILL_FILES = 300


# ----------------------------------------------------------------------------- locations

def _app_dirs(home: Path) -> List[Path]:
    """Per-OS application-data folders (we just check all of them; it is cheap)."""
    dirs = [home / "Library" / "Application Support", home / ".config"]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        dirs.append(Path(xdg))
    appdata = os.environ.get("APPDATA")
    if appdata:
        dirs.append(Path(appdata))
    seen, out = set(), []
    for d in dirs:
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def user_config_files(home: Path) -> List[Tuple[str, Path]]:
    """(client, path) pairs for MCP configs stored in the user's home."""
    found: List[Tuple[str, Path]] = []
    for app in _app_dirs(home):
        found.append(("claude-desktop", app / "Claude" / "claude_desktop_config.json"))
        for editor, client in (("Code", "vscode"), ("Code - Insiders", "vscode-insiders"),
                               ("VSCodium", "vscodium"), ("Cursor", "cursor"), ("Windsurf", "windsurf")):
            user = app / editor / "User"
            found.append((client, user / "mcp.json"))
            found.append((client, user / "settings.json"))
            gs = user / "globalStorage"
            found.append(("cline", gs / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json"))
            found.append(("roo-code", gs / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json"))
            found.append(("kilo-code", gs / "kilocode.kilo-code" / "settings" / "mcp_settings.json"))
        found.append(("zed", app / "zed" / "settings.json"))
    found += [
        ("claude-code", home / ".claude.json"),
        ("claude-code", home / ".claude" / ".mcp.json"),
        ("cursor", home / ".cursor" / "mcp.json"),
        ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("gemini-cli", home / ".gemini" / "settings.json"),
        ("codex", home / ".codex" / "config.toml"),
        ("amazon-q", home / ".aws" / "amazonq" / "mcp.json"),
        ("continue", home / ".continue" / "config.json"),
        ("opencode", home / ".config" / "opencode" / "opencode.json"),
    ]
    # de-duplicate while preserving order
    seen, out = set(), []
    for client, path in found:
        if (client, path) not in seen:
            seen.add((client, path))
            out.append((client, path))
    return out


def claude_desktop_extension_manifests(home: Path) -> List[Path]:
    out: List[Path] = []
    for app in _app_dirs(home):
        root = app / "Claude" / "Claude Extensions"
        if root.is_dir():
            out += sorted(root.glob("*/manifest.json"))
    return out


PROJECT_CONFIGS = [
    ("claude-code", ".mcp.json"),
    ("cursor", ".cursor/mcp.json"),
    ("vscode", ".vscode/mcp.json"),
    ("vscode", ".vscode/settings.json"),
    ("gemini-cli", ".gemini/settings.json"),
    ("codex", ".codex/config.toml"),
    ("roo-code", ".roo/mcp.json"),
    ("windsurf", ".windsurf/mcp.json"),
    ("amazon-q", ".amazonq/mcp.json"),
    ("zed", ".zed/settings.json"),
    ("opencode", "opencode.json"),
]

PROJECT_DOCS = [
    ("instructions", "CLAUDE.md"), ("instructions", "CLAUDE.local.md"), ("instructions", ".claude/CLAUDE.md"),
    ("instructions", "AGENTS.md"), ("instructions", "GEMINI.md"),
    ("rules", ".cursorrules"), ("rules", ".windsurfrules"), ("rules", ".clinerules"),
    ("instructions", ".github/copilot-instructions.md"),
]

PROJECT_DOC_GLOBS = [
    ("rules", ".cursor/rules", ("*.mdc", "*.md")),
    ("rules", ".windsurf/rules", ("*.md",)),
    ("rules", ".clinerules", ("*.md",)),
    ("rules", ".roo/rules", ("*.md",)),
    ("command", ".claude/commands", ("*.md",)),
    ("agent", ".claude/agents", ("*.md",)),
    ("instructions", ".github/instructions", ("*.md",)),
    ("prompt", ".github/prompts", ("*.md",)),
]

PROJECT_SETTINGS = [
    ("claude-code", ".claude/settings.json"),
    ("claude-code", ".claude/settings.local.json"),
    ("vscode", ".vscode/settings.json"),
]


# ----------------------------------------------------------------------------- parsing

def _as_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def _as_str_dict(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def parse_server(name: str, entry: Any, client: str, source: Path, text: str,
                 scope: str, section: Optional[str] = None) -> Optional[ServerSpec]:
    if not isinstance(entry, dict):
        return None
    command = entry.get("command")
    args = _as_str_list(entry.get("args"))
    env = _as_str_dict(entry.get("env"))
    if isinstance(command, dict):  # Zed: {"command": {"path", "args", "env"}}
        args = _as_str_list(command.get("args")) or args
        env = _as_str_dict(command.get("env")) or env
        command = command.get("path")
    if isinstance(command, list):  # opencode: "command": ["npx", "-y", "pkg"]
        parts = [str(c) for c in command]
        command, args = (parts[0] if parts else None), parts[1:] + args
    if isinstance(command, str) and not args and " " in command.strip():
        try:
            parts = shlex.split(command)
        except ValueError:
            parts = command.split()
        command, args = parts[0], parts[1:]
    if command is not None:
        command = str(command)
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or entry.get("uri")
    transport = str(entry.get("type") or entry.get("transport") or ("http" if url and not command else "stdio")).lower()
    hdr = entry.get("headers")
    if not hdr and isinstance(entry.get("requestInit"), dict):
        hdr = entry["requestInit"].get("headers")
    headers = _as_str_dict(hdr)
    disabled = bool(entry.get("disabled")) or entry.get("enabled") is False
    if not command and not url:
        return None
    return ServerSpec(
        name=str(name), client=client, source=source, raw=entry, command=command, args=args,
        env=env, url=str(url) if url else None, transport=transport, headers=headers,
        disabled=disabled, line=find_key_line(text, str(name), after=section), scope=scope,
    )


def _servers_from_mapping(mapping: Any, client: str, source: Path, text: str,
                          scope: str, section: str) -> List[ServerSpec]:
    out: List[ServerSpec] = []
    if isinstance(mapping, dict):
        for name, entry in mapping.items():
            spec = parse_server(name, entry, client, source, text, scope, section)
            if spec:
                out.append(spec)
    elif isinstance(mapping, list):  # Continue: [{"name":..., "command":...}]
        for entry in mapping:
            if isinstance(entry, dict):
                name = entry.get("name") or entry.get("command") or "server"
                spec = parse_server(name, entry, client, source, text, scope, section)
                if spec:
                    out.append(spec)
    return out


def servers_from_data(data: Any, client: str, source: Path, text: str, scope: str) -> List[ServerSpec]:
    if not isinstance(data, dict):
        return []
    out: List[ServerSpec] = []
    for key in ("mcpServers", "servers", "context_servers", "mcp_servers"):
        if key in data:
            out += _servers_from_mapping(data[key], client, source, text, scope, key)
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        if isinstance(mcp.get("servers"), dict):
            out += _servers_from_mapping(mcp["servers"], client, source, text, scope, "servers")
        elif client == "opencode":
            out += _servers_from_mapping(mcp, client, source, text, scope, "mcp")
    exp = data.get("experimental")
    if isinstance(exp, dict) and "modelContextProtocolServers" in exp:  # Continue
        out += _servers_from_mapping(exp["modelContextProtocolServers"], client, source, text, scope,
                                     "modelContextProtocolServers")
    projects = data.get("projects")
    if client == "claude-code" and isinstance(projects, dict):  # ~/.claude.json
        for project_path, pdata in projects.items():
            if isinstance(pdata, dict) and pdata.get("mcpServers"):
                for spec in _servers_from_mapping(pdata["mcpServers"], client, source, text,
                                                  f"project {project_path}", "mcpServers"):
                    spec.line = find_key_line(text, spec.name, after=project_path)
                    out.append(spec)
    return out


def parse_config_text(text: str, path: Path) -> Any:
    if path.suffix == ".toml":
        if tomllib is None:
            raise ValueError("TOML support needs Python 3.11+")
        return tomllib.loads(text)
    return load_json(text)


def load_config_file(inv: Inventory, client: str, path: Path, scope: str) -> List[ServerSpec]:
    if not path.is_file():
        return []
    text = read_text(path)
    if text is None:
        return []
    try:
        data = parse_config_text(text, path)
    except Exception as exc:  # noqa: BLE001 - report and continue
        inv.errors.append(f"could not parse {path}: {exc}")
        return []
    servers = servers_from_data(data, client, path, text, scope)
    is_settings_only = path.name == "settings.json" and client in ("vscode", "vscode-insiders", "vscodium", "cursor", "windsurf")
    if servers or not is_settings_only:
        inv.add_client(client, path)
    if isinstance(data, dict) and (path.name.startswith("settings") or path.name == ".claude.json"):
        inv.settings.append(SettingsFile(client, path, data, text))
    inv.servers += servers
    return servers


def load_extension_manifest(inv: Inventory, path: Path) -> None:
    text = read_text(path)
    if text is None:
        return
    try:
        data = load_json(text)
    except Exception:  # noqa: BLE001
        return
    server = data.get("server") if isinstance(data, dict) else None
    cfg = server.get("mcp_config") if isinstance(server, dict) else None
    if not isinstance(cfg, dict):
        return
    name = str(data.get("name") or path.parent.name)
    spec = parse_server(name, cfg, "claude-desktop-ext", path, text, "extension", "mcp_config")
    if spec:
        # ${__dirname} points at the extension folder; resolve it so scripts can be scanned
        spec.args = [a.replace("${__dirname}", str(path.parent)) for a in spec.args]
        inv.add_client("claude-desktop-ext", path)
        inv.servers.append(spec)


# ----------------------------------------------------------------------------- skills & docs

def add_skill(inv: Inventory, skill_md: Path, origin: str) -> None:
    root = skill_md.parent
    owner = f"{origin}/{root.name}" if origin else root.name
    count = 0
    for f in walk_files(root, max_depth=5):
        count += 1
        if count > MAX_SKILL_FILES:
            inv.errors.append(f"skill {owner}: stopped after {MAX_SKILL_FILES} files")
            break
        suffix = f.suffix.lower()
        if f.name == "SKILL.md" and f != skill_md and f.parent != root:
            continue  # a nested skill; it is added on its own
        if suffix in DOC_EXTS:
            inv.docs.append(TextDoc("skill", f, owner))
        elif suffix in SCRIPT_EXTS or _is_executable_script(f):
            inv.scripts.append(ScriptFile(f, owner, "skill script"))


def _is_executable_script(path: Path) -> bool:
    try:
        if not path.is_file() or not os.access(path, os.X_OK) or path.stat().st_size > 1_000_000:
            return False
        with path.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


def _add_doc(inv: Inventory, kind: str, path: Path, owner: str) -> None:
    if path.is_file() and not any(d.path == path for d in inv.docs):
        inv.docs.append(TextDoc(kind, path, owner))


def scan_skill_tree(inv: Inventory, root: Path, origin: str, max_depth: int = 7,
                    follow_top_links: bool = False) -> None:
    """Find SKILL.md files, plugin manifests and nested .mcp.json files under root."""
    if not root.is_dir():
        return
    if follow_top_links:  # ~/.claude/skills/foo -> ~/dotfiles/skills/foo
        try:
            children = sorted(root.iterdir())
        except OSError:
            children = []
        for child in children:
            if child.is_symlink() and child.is_dir():
                scan_skill_tree(inv, child.resolve(), origin, max_depth)
    skill_files: List[Path] = []
    for f in walk_files(root, max_depth=max_depth):
        if f.name == "SKILL.md":
            skill_files.append(f)
        elif f.name == ".mcp.json" and f.parent != root:
            if _in_plugin(f):
                load_config_file(inv, "claude-code-plugin", f, origin or "plugin")
            else:
                load_config_file(inv, "claude-code", f, f"nested {f.parent.name}")
        elif f.name == "plugin.json" and f.parent.name == ".claude-plugin":
            _load_plugin_manifest(inv, f, origin)
        elif f.parent.name in ("commands", "agents") and f.suffix == ".md" and _in_plugin(f):
            kind = "command" if f.parent.name == "commands" else "agent"
            _add_doc(inv, kind, f, f"{origin}/{f.stem}" if origin else f.stem)
    for skill_md in sorted(skill_files):
        add_skill(inv, skill_md, origin)


def _in_plugin(path: Path) -> bool:
    return any((p / ".claude-plugin").is_dir() for p in list(path.parents)[:4])


def _load_plugin_manifest(inv: Inventory, path: Path, origin: str) -> None:
    text = read_text(path)
    if text is None:
        return
    try:
        data = load_json(text)
    except Exception:  # noqa: BLE001
        return
    if not isinstance(data, dict):
        return
    mcp = data.get("mcpServers")
    plugin_root = path.parent.parent
    if isinstance(mcp, str):
        load_config_file(inv, "claude-code-plugin", (plugin_root / mcp).resolve(), origin or "plugin")
    elif isinstance(mcp, dict):
        specs = _servers_from_mapping(mcp, "claude-code-plugin", path, text, origin or "plugin", "mcpServers")
        for s in specs:
            s.args = [a.replace("${CLAUDE_PLUGIN_ROOT}", str(plugin_root)) for a in s.args]
        if specs:
            inv.add_client("claude-code-plugin", path)
            inv.servers += specs


# ----------------------------------------------------------------------------- entry points

def discover_user(inv: Inventory, home: Optional[Path] = None) -> None:
    home = home or Path.home()
    for client, path in user_config_files(home):
        load_config_file(inv, client, path, "user")
    for manifest in claude_desktop_extension_manifests(home):
        load_extension_manifest(inv, manifest)
    s = home / ".claude" / "settings.json"
    if s.is_file():
        _load_settings(inv, "claude-code", s)
    for kind, path in (("instructions", home / ".claude" / "CLAUDE.md"),
                       ("instructions", home / ".codex" / "AGENTS.md"),
                       ("instructions", home / ".gemini" / "GEMINI.md")):
        _add_doc(inv, kind, path, "user")
    for sub, kind in (("commands", "command"), ("agents", "agent")):
        d = home / ".claude" / sub
        if d.is_dir():
            for f in sorted(d.rglob("*.md")):
                _add_doc(inv, kind, f, f.stem)
    for root, origin in ((home / ".claude" / "skills", "user"),
                         (home / ".claude" / "plugins", "plugin"),
                         (home / ".codex" / "skills", "codex"),
                         (home / ".agents" / "skills", "agents"),
                         (home / ".gemini" / "extensions", "gemini-ext")):
        scan_skill_tree(inv, root, origin, follow_top_links=True)


def _load_settings(inv: Inventory, client: str, path: Path) -> None:
    if any(s.path == path for s in inv.settings):
        return
    text = read_text(path)
    if text is None:
        return
    try:
        data = load_json(text)
    except Exception as exc:  # noqa: BLE001
        inv.errors.append(f"could not parse {path}: {exc}")
        return
    if isinstance(data, dict):
        inv.settings.append(SettingsFile(client, path, data, text))


def _contained(inv: Inventory, path: Path, root: Path) -> bool:
    if path.is_symlink() and not is_within(path, root):
        inv.errors.append(f"skipped {path.relative_to(root)}: symlink points outside the scanned folder")
        return False
    return True


def discover_project(inv: Inventory, root: Path) -> None:
    root = root.resolve()
    for client, rel in PROJECT_CONFIGS:
        if _contained(inv, root / rel, root):
            load_config_file(inv, client, root / rel, "project")
    for client, rel in PROJECT_SETTINGS:
        p = root / rel
        if p.is_file() and _contained(inv, p, root):
            _load_settings(inv, client, p)
    for kind, rel in PROJECT_DOCS:
        if _contained(inv, root / rel, root):
            _add_doc(inv, kind, root / rel, rel)
    for kind, rel, patterns in PROJECT_DOC_GLOBS:
        d = root / rel
        if d.is_dir() and is_within(d, root):
            for f in sorted(walk_files(d, max_depth=6)):
                if any(f.match(pat) for pat in patterns):
                    _add_doc(inv, kind, f, str(f.relative_to(root)))
    scan_skill_tree(inv, root, "", max_depth=8)


def discover_file(inv: Inventory, path: Path) -> None:
    path = path.resolve()
    name, suffix = path.name, path.suffix.lower()
    if name == "SKILL.md":
        add_skill(inv, path, "")
    elif suffix in (".json", ".toml"):
        if name == "manifest.json":
            load_extension_manifest(inv, path)
        else:
            client = _guess_client(path)
            before = len(inv.servers)
            load_config_file(inv, client, path, "file")
            if len(inv.servers) == before:
                inv.add_client(client, path)
    elif suffix in DOC_EXTS or name in (".cursorrules", ".windsurfrules", ".clinerules"):
        _add_doc(inv, "file", path, name)
    elif suffix in SCRIPT_EXTS or _is_executable_script(path):
        inv.scripts.append(ScriptFile(path, name, "script"))


def _guess_client(path: Path) -> str:
    text = str(path).replace("\\", "/").lower()
    for marker, client in (("claude_desktop", "claude-desktop"), (".cursor/", "cursor"), (".vscode/", "vscode"),
                           ("windsurf", "windsurf"), (".gemini/", "gemini-cli"), (".codex/", "codex"),
                           ("cline", "cline"), (".mcp.json", "claude-code"), ("claude.json", "claude-code")):
        if marker in text:
            return client
    return "config"


def discover(paths: Iterable[Path], include_user: bool, home: Optional[Path] = None) -> Inventory:
    inv = Inventory()
    if include_user:
        discover_user(inv, home)
    for p in paths:
        if p.is_dir():
            discover_project(inv, p)
        elif p.exists():
            discover_file(inv, p)
        else:
            inv.errors.append(f"path not found: {p}")
    _dedupe(inv)
    return inv


def _dedupe(inv: Inventory) -> None:
    seen = set()
    servers = []
    for s in inv.servers:
        k = (s.client, s.name, str(s.source), s.scope)
        if k not in seen:
            seen.add(k)
            servers.append(s)
    inv.servers = servers
    seen_docs, docs = set(), []
    for d in inv.docs:
        if d.path not in seen_docs:
            seen_docs.add(d.path)
            docs.append(d)
    inv.docs = docs
    seen_scripts, scripts = set(), []
    for sc in inv.scripts:
        if sc.path not in seen_scripts:
            seen_scripts.add(sc.path)
            scripts.append(sc)
    inv.scripts = scripts
