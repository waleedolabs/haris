"""Core data types shared by every part of the scanner."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity '{value}' (choose from {choices})") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


def short_path(path: Optional[os.PathLike | str]) -> str:
    """Render a path with the home directory collapsed to ~."""
    if path is None:
        return ""
    text = str(path)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    if cwd and cwd != "/" and text.startswith(cwd + os.sep):
        return text[len(cwd) + 1:]
    home = str(Path.home())
    if home and home != "/" and text.startswith(home + os.sep):
        return "~" + text[len(home):]
    return text


@dataclass
class Location:
    path: Optional[str] = None
    line: Optional[int] = None

    def __str__(self) -> str:
        if not self.path:
            return ""
        text = short_path(self.path)
        return f"{text}:{self.line}" if self.line else text


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    target: str
    message: str
    location: Location = field(default_factory=Location)
    evidence: Optional[str] = None
    fix: Optional[str] = None

    def key(self) -> tuple:
        return (self.rule_id, self.target, self.location.path, self.location.line, self.evidence)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "title": self.title,
            "target": self.target,
            "message": self.message,
            "path": self.location.path,
            "line": self.location.line,
            "evidence": self.evidence,
            "fix": self.fix,
        }


@dataclass
class ServerSpec:
    """One MCP server entry, normalised across every client's config format."""

    name: str
    client: str
    source: Path
    raw: Dict[str, Any]
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    url: Optional[str] = None
    transport: str = "stdio"
    headers: Dict[str, str] = field(default_factory=dict)
    disabled: bool = False
    line: Optional[int] = None
    scope: str = "user"

    @property
    def key(self) -> str:
        return f"{self.client}:{self.name}"

    @property
    def from_scanned_folder(self) -> bool:
        """True for servers defined inside a folder being scanned (e.g. a repo you just cloned),
        as opposed to servers from your own client configs that already run on this machine."""
        return self.scope in ("project", "file") or self.scope.startswith("nested")

    @property
    def display(self) -> str:
        return f"{self.client} › {self.name}"

    @property
    def location(self) -> Location:
        return Location(str(self.source), self.line)

    def command_line(self, redacted: bool = True) -> str:
        if self.url and not self.command:
            line = self.url
        else:
            parts = [self.command or ""] + [str(a) for a in self.args]
            line = " ".join(p for p in parts if p)
        if redacted:
            from .checks.secrets import redact
            line = redact(line)
        return line


@dataclass
class TextDoc:
    """An instruction file an agent will read: SKILL.md, a rule file, CLAUDE.md…"""

    kind: str
    path: Path
    owner: str

    @property
    def display(self) -> str:
        return f"{self.kind} › {self.owner}"


@dataclass
class ScriptFile:
    """Executable code shipped with a skill or referenced by a local server."""

    path: Path
    owner: str
    kind: str = "skill script"

    @property
    def display(self) -> str:
        return f"{self.kind} › {self.owner}"


@dataclass
class HookCommand:
    """A command a plugin or settings file runs automatically on an agent event."""

    owner: str
    event: str
    command: str
    path: Path
    root: Optional[Path] = None

    @property
    def display(self) -> str:
        return f"hook › {self.owner}"


@dataclass
class SettingsFile:
    client: str
    path: Path
    data: Dict[str, Any]
    text: str


@dataclass
class Inventory:
    clients: Dict[str, List[Path]] = field(default_factory=dict)
    servers: List[ServerSpec] = field(default_factory=list)
    docs: List[TextDoc] = field(default_factory=list)
    scripts: List[ScriptFile] = field(default_factory=list)
    settings: List[SettingsFile] = field(default_factory=list)
    hooks: List[HookCommand] = field(default_factory=list)
    plugin_files: set = field(default_factory=set)  # files Claude loads from installed plugins
    errors: List[str] = field(default_factory=list)

    def add_client(self, client: str, path: Path) -> None:
        paths = self.clients.setdefault(client, [])
        if path not in paths:
            paths.append(path)

    @property
    def skill_count(self) -> int:
        return len({d.owner for d in self.docs if d.kind == "skill"})
