"""Small helpers: tolerant JSON loading, line lookup, safe file reading."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterator, Optional

MAX_TEXT_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", "target", ".tox", ".mypy_cache", ".pytest_cache", ".cache",
    "site-packages", ".gradle", ".idea",
}


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings intact."""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            # keep newlines so line numbers survive
            chunk = text[i:] if end == -1 else text[i:end + 2]
            out.append("\n" * chunk.count("\n"))
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def read_text(path: Path, limit: int = MAX_TEXT_BYTES) -> Optional[str]:
    try:
        if path.stat().st_size > limit:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, max(offset, 0)) + 1


def find_key_line(text: str, key: str, after: Optional[str] = None) -> Optional[int]:
    """Best-effort line number of a JSON/TOML key, optionally after a section key."""
    start = 0
    if after:
        m = re.search(re.escape(f'"{after}"'), text)
        if m:
            start = m.end()
    for pattern in (rf'"{re.escape(key)}"\s*:', rf"^\s*\[[^\]]*\b{re.escape(key)}\]", rf'"{re.escape(key)}"',
                    rf"(?<![\w-]){re.escape(key)}(?![\w-])"):
        m = re.compile(pattern, re.M).search(text, start)
        if m:
            return line_of(text, m.start())
    return None


_INVISIBLE_RUN = re.compile("[\U000E0000-\U000E01EF\u200b-\u200f\u2060-\u2064\u202a-\u202e\u2066-\u2069\ufeff\u00ad]+")


def make_visible(s: str) -> str:
    """Replace runs of invisible characters with a readable marker."""
    def repl(m: "re.Match[str]") -> str:
        n = len(m.group(0))
        return f"⟨{n} hidden char{'s' if n != 1 else ''}⟩"
    return _INVISIBLE_RUN.sub(repl, s)


def snippet(text: str, start: int, end: int, width: int = 50) -> str:
    a = max(0, start - width)
    b = min(len(text), end + width)
    s = text[a:b].replace("\n", " ").replace("\r", " ")
    s = make_visible(re.sub(r"\s+", " ", s).strip())
    if a > 0:
        s = "…" + s
    if b < len(text):
        s = s + "…"
    return s


def walk_files(root: Path, max_depth: int = 8, max_files: int = 20000) -> Iterator[Path]:
    root = root.resolve()
    base_depth = len(root.parts)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        depth = len(Path(dirpath).parts) - base_depth
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS] if depth < max_depth else []
        # keep agent folders even though they start with a dot
        for name in filenames:
            count += 1
            if count > max_files:
                return
            yield Path(dirpath) / name
