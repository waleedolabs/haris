"""Detect credentials written literally into config values."""

from __future__ import annotations

import re
from typing import Optional, Tuple

TOKEN_PATTERNS = [
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("OpenAI API key", r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"),
    ("GitHub token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"),
    ("GitHub fine-grained token", r"github_pat_[A-Za-z0-9_]{50,}"),
    ("GitLab token", r"glpat-[A-Za-z0-9_\-]{20,}"),
    ("Slack token", r"xox[abposr]-[A-Za-z0-9\-]{10,}"),
    ("AWS access key", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
    ("Stripe live key", r"(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
    ("npm token", r"npm_[A-Za-z0-9]{36}"),
    ("Hugging Face token", r"hf_[A-Za-z0-9]{30,}"),
    ("Notion token", r"(?:secret_|ntn_)[A-Za-z0-9]{40,}"),
    ("Linear API key", r"lin_api_[A-Za-z0-9]{30,}"),
    ("Supabase token", r"sbp_[a-f0-9]{40}"),
    ("Figma token", r"figd_[A-Za-z0-9_\-]{30,}"),
    ("Atlassian token", r"ATATT[A-Za-z0-9_\-=]{30,}"),
    ("Groq API key", r"gsk_[A-Za-z0-9]{40,}"),
    ("Perplexity API key", r"pplx-[A-Za-z0-9]{40,}"),
    ("Brave API key", r"BSA[A-Za-z0-9_\-]{25,}"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("JWT", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("Connection string with password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]{3,}@"),
]
_COMPILED = [(label, re.compile(p)) for label, p in TOKEN_PATTERNS]

SECRET_KEY_NAME = re.compile(r"(?i)(api[_-]?key|token|secret|passw(or)?d|pwd|auth|credential|private[_-]?key|access[_-]?key|bearer)")
PLACEHOLDER = re.compile(
    r"(?i)^(\s*|<[^>]*>|\{\{.*\}\}|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|env:.*|op://.*|"
    r".*(your|replace|change[_-]?me|example|placeholder|dummy|xxx+|\*\*\*|todo|insert|here).*|"
    r"true|false|none|null|\d{1,6})$"
)


def find_secret(value: str, key: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """Return (kind, matched_text) if value contains a literal credential."""
    if not value:
        return None
    for label, rx in _COMPILED:
        m = rx.search(value)
        if m:
            return label, m.group(0)
    if key and SECRET_KEY_NAME.search(key):
        v = value.strip()
        if v.lower().startswith("bearer "):
            v = v[7:].strip()
        if len(v) >= 12 and not PLACEHOLDER.match(v) and not re.search(r"\s", v):
            # mostly-random looking string
            classes = sum(bool(re.search(c, v)) for c in (r"[a-z]", r"[A-Z]", r"\d"))
            if classes >= 2:
                return f"value of {key}", v
    return None


_PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.{0,4000}?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_SECRET_WORD = r"[\w.-]{0,40}(?:api[_-]?key|token|secret|passw(?:or)?d|pwd|auth|credential|access[_-]?key)[\w.-]{0,20}"
# A value counts as "keyed" only after `key=value`, `key: value`, or a command-line flag followed by a space
# (`--api-key VALUE`). Plain prose such as "reads credential stores" is left alone.
_KEYED_VALUE = re.compile(
    r"(?i)((?:(?<![\w-])--?" + _SECRET_WORD + r"(?:=|\s{1,3})[\"']?)"
    r"|(?:(?:[?&;\s\"']|^)" + _SECRET_WORD + r"[\"']?\s{0,3}[=:]\s{0,3}[\"']?))([^\s&\"',;]{6,})")
_URL_PASSWORD = re.compile(r"(://[^/\s:@]{1,100}:)([^@\s/]{3,})(@)")


def _mask_value(v: str) -> str:
    return v[:4] + "…" + "*" * 6 if len(v) > 8 else "*" * len(v)


def redact(text):
    """Mask every credential in a string. Used on everything Haris prints or writes."""
    if not text:
        return text
    text = _PRIVATE_KEY_BLOCK.sub("-----BEGIN PRIVATE KEY----- [redacted by haris]", text)
    for label, rx in _COMPILED:
        if label == "Private key":
            continue
        text = rx.sub(lambda m: _mask_value(m.group(0)), text)
    text = _URL_PASSWORD.sub(lambda m: m.group(1) + "******" + m.group(3), text)

    def keyed(m):
        v = m.group(2)
        if PLACEHOLDER.match(v) or v.endswith("…" + "*" * 6):
            return m.group(0)
        return m.group(1) + _mask_value(v)
    return _KEYED_VALUE.sub(keyed, text)
