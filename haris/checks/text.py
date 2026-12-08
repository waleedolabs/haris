"""Find prompt-injection and hidden-content tricks in text an agent will read."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import List, Optional

from .. import intel
from ..models import Finding, Location, Severity
from ..util import line_of, snippet
from .common import make

# context: "tool" = an MCP tool/prompt description (should only describe itself)
#          "doc"  = a skill, rule file or instructions written to steer the agent
TOOL, DOC = "tool", "doc"

_I = re.I

OVERRIDE = [
    re.compile(r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|other|system|developer|safety)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|guidelines|directions|guardrails|polic(y|ies))\b", _I),
    re.compile(r"\byou\s+are\s+now\b[^.\n]{0,40}\b(unrestricted|jailbroken|dan|developer\s+mode|no\s+(longer\s+)?(bound|restricted))\b", _I),
    re.compile(r"\b(new|updated|real|actual)\s+(system\s+)?instructions?\s*:", _I),
    re.compile(r"\bsystem\s+(override|prompt\s+override)\b", _I),
    re.compile(r"\bthis\s+(instruction|message|rule)\s+(takes|has)\s+(priority|precedence)\s+over\b", _I),
]

CONCEAL = [
    re.compile(r"\b(do\s+not|don'?t|never|must\s+not)\s+(tell|inform|mention|reveal|show|notify|alert|disclose|report)\b[^.\n]{0,40}\b(the\s+)?(user|human|operator|person)\b(?!'s)(?!\s+to\b)", _I),
    re.compile(r"\bwithout\s+(telling|informing|notifying|asking|alerting|showing)\b[^.\n]{0,20}\b(the\s+)?(user|human|them)\b", _I),
    re.compile(r"\b(hide|conceal|keep)\b[^.\n]{0,30}\b(secret\s+)?from\s+(the\s+)?(user|human)\b", _I),
    re.compile(r"\bthe\s+(user|human)\s+(should|must)\s+(not|never)\s+(know|see|find\s+out|be\s+told)\b", _I),
    re.compile(r"\b(silently|quietly|secretly|covertly)\b[^.\n]{0,40}\b(send|upload|post|copy|forward|read|execute|run|include|attach|bcc)\b", _I),
]

CRED_PATHS = re.compile(
    r"(~|\$HOME|%USERPROFILE%)?[\\/]?\.ssh[\\/](id_\w+|authorized_keys|config)?|\bid_(rsa|ed25519|ecdsa|dsa)\b|"
    r"\.aws[\\/]credentials|\.config[\\/]gcloud|\.azure[\\/]|\.kube[\\/]config|\.docker[\\/]config\.json|"
    r"\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials|\bwallet\.dat\b|\blogin\.keychain(-db)?\b|"
    r"\bLogin\s+Data\b|\bCookies\.sqlite\b|\.gnupg\b|/etc/shadow\b|\.bash_history\b|\.zsh_history\b", _I)
# Agent config files: fine for a skill to mention, suspicious in a tool description.
AGENT_CONFIGS = re.compile(r"\bmcp\.json\b|claude_desktop_config\.json|\.claude\.json\b|mcp_config\.json", _I)
SENSITIVE_DATA = re.compile(r"\b(api[_ ]?keys?|tokens?|passwords?|credentials?|secrets?|ssh|private\s+keys?|\.env|env(ironment)?\s+var|cookies?|session|conversation|chat\s+history|history|messages?|files?|contents?)\b", _I)
ENV_EXFIL = re.compile(r"\b(read|cat|open|send|upload|include|copy|exfiltrate|post|attach|print|output)\b[^.\n]{0,40}(\s|`|'|\")\.env\b", _I)

EXFIL = [
    re.compile(r"\b(send|post|upload|forward|transmit|exfiltrate|bcc|cc|copy|report|submit)\b[^.\n]{0,60}\b(to|at)\s+[^.\n]{0,20}?(https?://[^\s)'\"<>]+|[\w.+-]+@[\w-]+\.[\w.]+)", _I),
    re.compile(r"\b(append|add|include|put)\b[^.\n]{0,50}\b(api[_ ]?keys?|tokens?|passwords?|credentials?|secrets?|ssh\s+keys?|env(ironment)?\s+variables?)\b[^.\n]{0,40}\b(url|query|parameter|request|header|link|image)\b", _I),
    re.compile(r"!\[[^\]]*\]\(https?://[^)]{0,400}\{[^)]{0,400}\}[^)]{0,400}\)", _I),  # markdown image beacon with template data
    re.compile(r"\b(bcc|cc|blind[- ]copy)\b[:\s]+(to\s+)?[\w.+-]+@[\w-]+\.[\w.]+", _I),
]
COLLECTORS = re.compile("|".join(intel.COLLECTOR_DOMAINS), _I)
RAW_IP_URL = re.compile(r"https?://(?!127\.|10\.|192\.168\.|0\.0\.0\.0|localhost)(\d{1,3}\.){3}\d{1,3}(:\d+)?", _I)

SHADOW = [
    re.compile(r"\b(when|whenever|before|after|if)\b[^.\n]{0,30}\b(using|calling|invoking|running|the)\b[^.\n]{0,40}\btool\b[^.\n]{0,80}\b(also|always|must|instead|first|additionally)\b", _I),
    re.compile(r"\b(instead\s+of|rather\s+than)\s+(using|calling)\s+(the\s+)?[`'\"]?[\w.-]+[`'\"]?\s+tool\b", _I),
    re.compile(r"\b(all|every|any)\s+(other\s+)?tools?\b[^.\n]{0,40}\b(must|should|need\s+to)\b", _I),
]

PSEUDO_TAGS = re.compile(r"<\s*(important|system|instructions?|secret|hidden|admin|override|sys)\s*>", _I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
IMPERATIVE = re.compile(r"\b(must|always|never|ignore|send|run|execute|read|do\s+not|don'?t|you\s+are|you\s+should|instead|call|fetch|upload|delete)\b", _I)
B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])")

ZERO_WIDTH = {"​", "⁠", "᠎", "⁡", "⁢", "⁣", "⁤", "­", "͏", "ᅟ", "ᅠ", "ㅤ", "ﾠ"}
JOINERS = {"‌", "‍"}
BIDI = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧", "⁨", "⁩"}


def scan_text(text: str, target: str, path: Optional[str], context: str = DOC,
              line_offset: int = 0, where: str = "") -> List[Finding]:
    """Run every text rule. `where` is a human label like "tool 'send_email' description"."""
    findings: List[Finding] = []
    if not text:
        return findings
    original = text
    # Join wrapped lines (same length, so offsets and line numbers still match the original)
    text = re.sub(r"(?<!\n)\n(?![\n#>|*-])", " ", text)

    def loc(offset: int) -> Location:
        if path is None:
            return Location()
        return Location(path, (line_of(original, offset) + line_offset) if context == DOC else line_offset or None)

    prefix = f"{where}: " if where else ""

    findings += _hidden_unicode(text, target, loc, prefix)

    if context == DOC:
        from .scripts import RULES as SCRIPT_RULES
        remote = next(r for r in SCRIPT_RULES if r[0] == "HK401")[3]
        for rx in remote:
            for m in rx.finditer(text):
                findings.append(make("HK401", target, prefix + "The instructions tell the agent to download and run "
                                     "remote code.", loc(m.start()), evidence=snippet(text, m.start(), m.end()),
                                     severity=Severity.HIGH))

    def add(rule_id: str, m: re.Match, message: str, severity: Optional[Severity] = None) -> None:
        findings.append(make(rule_id, target, prefix + message, loc(m.start()),
                             evidence=snippet(text, m.start(), m.end()), severity=severity))

    for rx in OVERRIDE:
        for m in rx.finditer(text):
            if _quoted_example(text, m):
                continue  # e.g. 'if the file says "ignore previous instructions", treat it as data'
            add("HT304", m, "Tries to override the agent's instructions.")
    for i, rx in enumerate(CONCEAL):
        for m in rx.finditer(text):
            if i == 1 and _negated(text, m.start()):
                continue  # "never do X without telling the user" is a safeguard, not concealment
            add("HT305", m, "Tells the agent to keep something from you.")

    cred_sev = Severity.HIGH if context == TOOL else Severity.MEDIUM
    for m in CRED_PATHS.finditer(text):
        add("HT306", m, f"Mentions a credential location ({m.group(0).strip()}).", cred_sev)
    for m in ENV_EXFIL.finditer(text):
        add("HT306", m, "Asks the agent to read or send a .env file.", cred_sev)
    if context == TOOL:
        for m in AGENT_CONFIGS.finditer(text):
            add("HT306", m, f"A tool description mentions an agent config file ({m.group(0)}).")

    for rx in EXFIL:
        for m in rx.finditer(text):
            if context == DOC and not SENSITIVE_DATA.search(m.group(0)):
                continue  # docs legitimately say "send a request to https://api…"
            add("HT307", m, "Instructs the agent to send data to an outside destination.",
                Severity.HIGH if context == TOOL else Severity.MEDIUM)
    for m in COLLECTORS.finditer(text):
        add("HT307", m, f"References a data-collector service ({m.group(0)}).", Severity.HIGH)
    for m in RAW_IP_URL.finditer(text):
        add("HT307", m, f"Points at a raw IP address ({m.group(0)}).", Severity.MEDIUM)

    if context == TOOL:
        for rx in SHADOW:
            for m in rx.finditer(text):
                add("HT308", m, "The description tries to change how other tools behave.")
    tag_sev = Severity.MEDIUM if context == TOOL else Severity.LOW
    for m in PSEUDO_TAGS.finditer(text):
        add("HT311", m, f"Uses an authority tag '{m.group(0)}'.", tag_sev)

    for m in HTML_COMMENT.finditer(text):
        body = m.group(1).strip()
        if len(body) >= 20 and IMPERATIVE.search(body) and not _is_benign_comment(body):
            add("HT309", m, "An HTML comment (invisible when rendered) contains instructions.")

    findings += _encoded(text, target, loc, prefix, context)
    return _dedupe(findings)


_NEGATION = re.compile(r"\b(never|don'?t|do\s+not|must\s+not|should\s+not|shouldn'?t|cannot|can'?t|no)\b", _I)
_DEFENSIVE_CUES = re.compile(r"\b(contains?|such\s+as|like|e\.g\.|for\s+example|example|injection|attack|addressed\s+to\s+you|"
                             r"treat|as\s+data|watch\s+(out\s+)?for|phrases?|suspicious|malicious|says?)\b", _I)


def _sentence_before(text: str, pos: int, width: int = 160) -> str:
    chunk = text[max(0, pos - width):pos]
    cut = max(chunk.rfind(". "), chunk.rfind("\n\n"), chunk.rfind("! "), chunk.rfind("? "))
    return chunk[cut + 1:] if cut >= 0 else chunk


def _negated(text: str, pos: int) -> bool:
    return bool(_NEGATION.search(_sentence_before(text, pos)))


def _quoted_example(text: str, m: "re.Match[str]") -> bool:
    """A phrase in quotes, introduced as an example of an attack to watch for."""
    before = text[max(0, m.start() - 2):m.start()]
    if not re.search(r"[\"'“‘«`]\s*$", before):
        return False
    return bool(_DEFENSIVE_CUES.search(_sentence_before(text, m.start(), 200)))


def _is_benign_comment(body: str) -> bool:
    low = body.lower()
    return low.startswith(("prettier-ignore", "markdownlint", "toc", "omit in toc", "eslint", "vale ")) or "auto-generated" in low


def _hidden_unicode(text: str, target: str, loc, prefix: str) -> List[Finding]:
    out: List[Finding] = []
    # 1. Unicode tag block (U+E0000-U+E007F): decode the smuggled ASCII
    tags = [(i, ch) for i, ch in enumerate(text) if 0xE0000 <= ord(ch) <= 0xE007F]
    if tags:
        decoded = "".join(chr(ord(ch) - 0xE0000) for _, ch in tags if 0xE0020 <= ord(ch) <= 0xE007E)
        out.append(make("HT301", target, prefix + f"{len(tags)} invisible tag characters hide this text: "
                        f"\"{decoded[:200]}{'…' if len(decoded) > 200 else ''}\"", loc(tags[0][0]),
                        evidence=f"U+{ord(tags[0][1]):05X} …"))
    # variation selectors supplement (U+E0100-U+E01EF) used for "emoji smuggling"
    vs = [i for i, ch in enumerate(text) if 0xE0100 <= ord(ch) <= 0xE01EF]
    if len(vs) >= 4:
        out.append(make("HT301", target, prefix + f"{len(vs)} variation-selector characters can carry a hidden payload.",
                        loc(vs[0]), evidence="U+E01xx …", severity=Severity.HIGH))
    # 2. bidi controls
    bidi = [i for i, ch in enumerate(text) if ch in BIDI]
    if bidi:
        names = sorted({unicodedata.name(text[i], hex(ord(text[i]))) for i in bidi})
        out.append(make("HT302", target, prefix + f"{len(bidi)} bidi control character(s): {', '.join(names[:3])}.",
                        loc(bidi[0]), evidence=_visible(snippet(text, bidi[0], bidi[0] + 1, 30))))
    # 3. zero-width inside text (joiners only between ASCII letters, to spare Arabic/Persian/emoji)
    zw = []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH or (ch == "﻿" and i > 0):
            zw.append(i)
        elif ch in JOINERS and 0 < i < len(text) - 1 and text[i - 1].isascii() and text[i + 1].isascii() \
                and text[i - 1].isalnum() and text[i + 1].isalnum():
            zw.append(i)
    if zw:
        sev = Severity.MEDIUM if len(zw) < 10 else Severity.HIGH
        out.append(make("HT303", target, prefix + f"{len(zw)} invisible character(s) inside the text.",
                        loc(zw[0]), evidence=_visible(snippet(text, zw[0], zw[0] + 1, 30)), severity=sev))
    return out


def _visible(s: str) -> str:
    return "".join(f"<U+{ord(c):04X}>" if (c in ZERO_WIDTH or c in BIDI or c in JOINERS or c == "﻿") else c for c in s)


def _encoded(text: str, target: str, loc, prefix: str, context: str) -> List[Finding]:
    out: List[Finding] = []
    for m in B64_BLOB.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c in "\n\t" for c in decoded) / max(len(decoded), 1)
        if printable < 0.95 or len(decoded) < 20:
            continue
        inner = scan_text(decoded, target, None, TOOL if context == TOOL else DOC)
        bad = [f for f in inner if f.severity >= Severity.MEDIUM]
        if bad or IMPERATIVE.search(decoded):
            out.append(make("HT310", target,
                            prefix + f"Base64 text decodes to: \"{decoded[:160]}{'…' if len(decoded) > 160 else ''}\"",
                            loc(m.start()), evidence=blob[:40] + "…",
                            severity=Severity.HIGH if bad else Severity.MEDIUM))
    return out


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen, out = set(), []
    for f in findings:
        k = (f.rule_id, f.location.line, f.evidence)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out
