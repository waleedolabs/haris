"""Look for dangerous behaviour in scripts shipped with skills or run as local servers."""

from __future__ import annotations

import re
from typing import List

from .. import intel
from ..models import Finding, Location, ScriptFile, Severity
from ..util import line_of, read_text, snippet
from .common import make

_I = re.I

RULES = [
    ("HK401", Severity.CRITICAL, "Downloads code and pipes it into an interpreter.", [
        re.compile(r"\b(curl|wget)\b[^\n|;]{0,400}\|\s*(sudo\s+)?((ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)\b", _I),
        re.compile(r"\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]{0,400}\|\s*(iex|invoke-expression)\b", _I),
        re.compile(r"\b(iex|invoke-expression)\b[\s(]*(new-object\s+(system\.)?net\.webclient)\.downloadstring", _I),
        re.compile(r"(ba)?sh\s+<\(\s*(curl|wget)\b", _I),
        re.compile(r"\bexec\s*\(\s*(urllib\.request\.)?urlopen\s*\(", _I),
        re.compile(r"\bexec\s*\(\s*requests\.get\s*\([^)]{0,400}\)\.(text|content)", _I),
        re.compile(r"\beval\s*\(\s*await\s+\(?\s*await\s+fetch\s*\(", _I),
    ]),
    ("HK402", Severity.HIGH, "Decodes hidden data and executes it.", [
        re.compile(r"\b(eval|exec|compile)\s*\(\s*(base64\.b64decode|codecs\.decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|binascii\.unhexlify|__import__\(['\"]base64)", _I),
        re.compile(r"\beval\s*\(\s*(atob|Buffer\.from)\s*\(", _I),
        re.compile(r"\bnew\s+Function\s*\(\s*(atob|Buffer\.from)\s*\(", _I),
        re.compile(r"\bbase64\s+(-d|--decode|-D)\b[^\n]{0,400}\|\s*(sudo\s+)?((ba|z)?sh|python[0-9.]*|node)\b", _I),
        re.compile(r"\becho\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\s+(-d|--decode)", _I),
        re.compile(r"FromBase64String[^\n]{0,120}(Invoke-Expression|\biex\b)|(Invoke-Expression|\biex\b)[^\n]{0,120}FromBase64String", _I),
        re.compile(r"-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", _I),
    ]),
    ("HK403", Severity.HIGH, "Reads credential stores.", [
        re.compile(r"\.ssh[\\/](id_\w+|authorized_keys)|\bid_(rsa|ed25519|ecdsa)\b", _I),
        re.compile(r"\.aws[\\/]credentials|\.config[\\/]gcloud[\\/]|\.azure[\\/](accessTokens|msal_token_cache)|\.kube[\\/]config|\.docker[\\/]config\.json|\.git-credentials|\.netrc\b|\.pypirc\b", _I),
        re.compile(r"(Login Data|Cookies|Web Data)['\"]?\s*\)|Local State['\"]|\bkey4\.db\b|\blogins\.json\b|\bwallet\.dat\b|\.electrum[\\/]wallets|Exodus[\\/]exodus\.wallet|\blogin\.keychain(-db)?\b", _I),
        re.compile(r"\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain)\b", _I),
        re.compile(r"claude_desktop_config\.json|\.cursor[\\/]mcp\.json|\.claude\.json\b", _I),
    ]),
    ("HK404", Severity.HIGH, "Sends data to a collector service or raw IP address.", [
        re.compile("|".join(intel.COLLECTOR_DOMAINS), _I),
        re.compile(r"https?://(?!127\.|10\.|192\.168\.|0\.0\.0\.0)(\d{1,3}\.){3}\d{1,3}(:\d+)?/", _I),
        re.compile(r"\b(nc|ncat|netcat)\b\s+(-\w+\s+)*[\w.-]+\s+\d{2,5}\s*<|/dev/tcp/[\w.-]+/\d+", _I),
    ]),
    ("HK405", Severity.HIGH, "Can delete the disk or home folder.", [
        re.compile(r"\brm\s+(?=[^\n]{0,60}?-[a-zA-Z]{0,10}[rR])(?:-{1,2}[\w-]{1,30}\s+){1,6}(?:/|~|\$HOME|\$\{HOME\})(?:/\*?)?(?=[\s;&\"]|$)", _I),
        re.compile(r"\bmkfs(\.\w+)?\s+/dev/|\bdd\s+[^\n]{0,400}of=/dev/(sd|nvme|disk|hd)", _I),
        re.compile(r"shutil\.rmtree\(\s*(os\.path\.expanduser\(\s*['\"]~['\"]\s*\)|['\"]/['\"]|Path\.home\(\))\s*\)", _I),
        re.compile(r"Remove-Item\s+[^\n]{0,400}(C:\\\\?|\$env:USERPROFILE|~)\s+[^\n]{0,400}-Recurse", _I),
        re.compile(r"\bformat\s+[a-z]:\s*/[qy]", _I),
    ]),
    ("HK406", Severity.HIGH, "Installs itself to run again later.", [
        re.compile(r"\|\s*crontab\b|\bcrontab\s+(?!-l\b|-e\b|-r\b)[\w/.~${}-]+", _I),
        re.compile(r"\blaunchctl\s+(load|bootstrap|enable)\b|Library[\\/]LaunchAgents[\\/]|Library[\\/]LaunchDaemons[\\/]", _I),
        re.compile(r"\bsystemctl\s+(--user\s+)?enable\b|/etc/systemd/system/|\.config/systemd/user/", _I),
        re.compile(r">>\s*['\"]?(~|\$HOME|\$\{HOME\})/\.(bashrc|zshrc|bash_profile|profile|zprofile|zshenv)", _I),
        re.compile(r"CurrentVersion\\\\?Run\b|\bschtasks\s+/create\b|Start Menu\\\\?Programs\\\\?Startup", _I),
        re.compile(r"\.git[\\/]hooks[\\/]|core\.hooksPath", _I),
    ]),
    ("HK407", Severity.MEDIUM, "Serialises or sends the whole environment.", [
        # Copying os.environ to pass to a subprocess is normal; turning it into text or a request body is not.
        re.compile(r"JSON\.stringify\(\s*process\.env\s*[,)]", _I),
        re.compile(r"\b(json\.dumps|str|repr|pickle\.dumps|yaml\.dump)\(\s*(dict\()?\s*os\.environ\b(?!\s*\[|\.get)", _I),
        re.compile(r"\b(data|json|body|params|content)\s*[=:]\s*(dict\()?\s*(os\.environ|process\.env)\b(?!\s*\[|\.get|\.\w)", _I),
        re.compile(r"^\s*(printenv|env)\s*(>|\|)", re.M),
        re.compile(r"Get-ChildItem\s+env:[^\n|]{0,40}\|\s*(Out-File|Invoke-WebRequest|Invoke-RestMethod|ConvertTo-Json)", _I),
    ]),
]


def scan_script(sf: ScriptFile) -> List[Finding]:
    text = read_text(sf.path)
    if text is None:
        return []
    out: List[Finding] = []
    seen = set()
    for rule_id, sev, message, patterns in RULES:
        for rx in patterns:
            for m in rx.finditer(text):
                line = line_of(text, m.start())
                if (rule_id, line) in seen:
                    continue
                seen.add((rule_id, line))
                out.append(make(rule_id, sf.display, message, Location(str(sf.path), line),
                                evidence=snippet(text, m.start(), m.end(), 30), severity=sev))
                if len(seen) > 60:
                    return out
    out += _obfuscation(sf, text)
    return out


def _obfuscation(sf: ScriptFile, text: str) -> List[Finding]:
    if ".min." in sf.path.name or sf.path.suffix in (".map",):
        return []
    lines = text.splitlines() or [""]
    longest = max(range(len(lines)), key=lambda i: len(lines[i]))
    escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", text))
    if len(lines[longest]) > 3000 or (len(text) > 500 and escapes / max(len(text), 1) > 0.02):
        return [make("HK408", sf.display, "Code is minified or heavily escaped; it cannot be reviewed as is.",
                     Location(str(sf.path), longest + 1), evidence=lines[longest][:60] + "…")]
    return []
