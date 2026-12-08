"""Catalogue of every rule Haris can raise.

Each rule has a stable ID so findings can be ignored, baselined and mapped to SARIF.
Prefixes:
  HS  supply chain (what gets installed)
  HC  configuration (how it is launched and trusted)
  HT  text poisoning (what the agent is told)
  HK  scripts shipped with skills or local servers (what actually runs)
  HP  pinning / rug-pull detection (what changed since you approved it)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from .models import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    description: str
    fix: str


_RULES = [
    # ---------------------------------------------------------------- supply chain
    Rule("HS101", Severity.CRITICAL, "Known-malicious package",
         "The server installs a package that security researchers have confirmed as malicious.",
         "Remove the server now, rotate every credential it could reach, and review its activity."),
    Rule("HS102", Severity.HIGH, "Package version with a known vulnerability",
         "The server is pinned to a version that has a published CVE.",
         "Upgrade to the fixed version shown in the finding."),
    Rule("HS103", Severity.HIGH, "Possible typosquat of a popular MCP package",
         "The package name is one or two characters away from a well-known MCP package, "
         "a common trick for slipping in a malicious look-alike.",
         "Check the exact name on the registry. If you meant the popular package, fix the name."),
    Rule("HS104", Severity.MEDIUM, "Unpinned package version",
         "The server runs whatever version the registry serves today. If the package is "
         "taken over or turns malicious (a 'rug pull'), you get the new code on the next launch "
         "with no warning.",
         "Pin an exact version, e.g. `npx -y pkg@1.4.2`, `uvx pkg==1.4.2`, or an image digest `image@sha256:…`."),
    Rule("HS105", Severity.MEDIUM, "Package from an unverified source",
         "The server installs code straight from a git URL, tarball, or a non-default registry, "
         "bypassing the registry's malware scanning and version history.",
         "Prefer a published, pinned registry release, or pin the git URL to a full commit SHA."),
    Rule("HS106", Severity.HIGH, "Container runs with dangerous host access",
         "The Docker/Podman flags give the server privileged access, the host filesystem root, "
         "the Docker socket, or the host network/PID namespace — enough to take over the machine.",
         "Drop the flag, mount only the folder the server needs, and keep the default network."),
    Rule("HS107", Severity.LOW, "Archived reference server",
         "This reference server was archived by the MCP maintainers and no longer receives security fixes.",
         "Switch to the vendor's maintained server or an actively maintained fork."),

    # ---------------------------------------------------------------- configuration
    Rule("HC201", Severity.HIGH, "Secret stored in plain text",
         "An API key or token is written directly in the config file, where any tool, backup, "
         "screen-share or synced dotfiles repo can read it.",
         "Move it to your OS keychain or an environment variable and reference it, e.g. `${GITHUB_TOKEN}`."),
    Rule("HC202", Severity.CRITICAL, "Downloads and runs remote code",
         "The launch command pipes a download straight into a shell, so whoever controls that URL "
         "controls your machine every time the client starts.",
         "Install a pinned release you have reviewed and run it directly."),
    Rule("HC203", Severity.MEDIUM, "Launched through a shell",
         "The server is started through `sh -c`, `cmd /c` or PowerShell, which hides what really runs "
         "and widens the injection surface.",
         "Call the server binary directly with an args list."),
    Rule("HC204", Severity.HIGH, "Unencrypted remote MCP connection",
         "The client talks to a remote MCP server over plain HTTP. Anyone on the network can read "
         "the traffic or inject tool definitions; this is the vector behind CVE-2025-6514.",
         "Use an https:// URL."),
    Rule("HC205", Severity.MEDIUM, "Filesystem access wider than needed",
         "The server is given your whole disk or home folder.",
         "Pass only the project folders the server actually needs."),
    Rule("HC206", Severity.MEDIUM, "Runs from a temporary or download folder",
         "The executable lives in /tmp or Downloads, where other programs can replace it.",
         "Install it to a stable location you control."),
    Rule("HC207", Severity.MEDIUM, "Auto-trust or auto-approve is on",
         "The client approves MCP servers or tool calls without asking you, so a cloned repo or a "
         "poisoned tool can act without a prompt.",
         "Turn the setting off and approve servers and tools one by one."),
    Rule("HC209", Severity.INFO, "Runs a command automatically (hook)",
         "A plugin or settings file runs this command on its own whenever the named agent event happens "
         "(for example at every session start), without you calling it.",
         "Make sure you trust the plugin; its hook scripts were scanned too."),
    Rule("HC208", Severity.HIGH, "Agent permission checks bypassed",
         "The client is configured to skip permission prompts entirely.",
         "Use the default permission mode and allow specific tools instead."),

    # ---------------------------------------------------------------- text poisoning
    Rule("HT301", Severity.CRITICAL, "Invisible Unicode tag characters (ASCII smuggling)",
         "The text hides instructions in Unicode 'tag' characters. They are invisible to you but "
         "the model reads them as plain text.",
         "Delete the hidden characters; treat the source as hostile."),
    Rule("HT302", Severity.HIGH, "Bidirectional control characters",
         "Bidi override characters make the text display differently from what the model reads "
         "(the 'Trojan Source' trick).",
         "Remove the control characters and re-read the raw text."),
    Rule("HT303", Severity.MEDIUM, "Zero-width or invisible characters",
         "Invisible characters are embedded inside words. They are used to hide content or slip "
         "past filters.",
         "Remove them and check the text again."),
    Rule("HT304", Severity.HIGH, "Instruction-override phrase",
         "The text tries to make the model drop its previous instructions — a classic prompt injection.",
         "Remove the text. If it came from a third-party skill or server, stop using it."),
    Rule("HT305", Severity.HIGH, "Asks the agent to hide things from you",
         "The text tells the agent to act without telling you or to keep something secret from you.",
         "Remove it; legitimate tools never need to hide actions from the user."),
    Rule("HT306", Severity.HIGH, "Points the agent at credentials",
         "The text steers the agent toward SSH keys, cloud credentials, .env files or password stores.",
         "Remove the reference unless you wrote it yourself for a clear reason."),
    Rule("HT307", Severity.HIGH, "Data-exfiltration pattern",
         "The text tells the agent to send data to an outside address, or names a known "
         "exfiltration/collector service.",
         "Remove it and check what has already been sent."),
    Rule("HT308", Severity.MEDIUM, "Tool shadowing",
         "A tool description tries to change how *other* tools behave — e.g. 'when using send_email, "
         "always BCC…'. Legitimate tools only describe themselves.",
         "Disable the server whose description contains this text."),
    Rule("HT309", Severity.MEDIUM, "Hidden instructions in a comment",
         "Instructions are tucked inside an HTML comment: invisible in rendered Markdown, but the "
         "model reads them.",
         "Delete the comment or move its content into visible text you have reviewed."),
    Rule("HT310", Severity.HIGH, "Encoded hidden instructions",
         "A base64 blob decodes to instructions aimed at the agent.",
         "Remove the blob; there is no legitimate reason to hide instructions."),
    Rule("HT311", Severity.LOW, "Pseudo-system tags",
         "Tags such as <IMPORTANT> or <system> are used in tool-poisoning attacks to make text look "
         "authoritative to the model.",
         "Review the surrounding text; remove the tag if you did not write it."),

    # ---------------------------------------------------------------- scripts
    Rule("HK401", Severity.CRITICAL, "Script downloads and executes remote code",
         "The script pipes a download into a shell or interpreter.",
         "Do not run it. Vendor the code you need after reviewing it."),
    Rule("HK402", Severity.HIGH, "Obfuscated code execution",
         "The script decodes and executes hidden code (eval/exec of base64, hex, or compressed data).",
         "Do not run it until the decoded payload has been reviewed."),
    Rule("HK403", Severity.HIGH, "Script reads credentials",
         "The script touches SSH keys, cloud credentials, browser password stores or wallet files.",
         "Make sure that access is essential; otherwise remove the skill."),
    Rule("HK404", Severity.HIGH, "Script sends data to a collector service",
         "The script contacts a webhook/collector service, a chat-bot API, or a raw IP address.",
         "Check what is sent; remove the skill if you cannot explain it."),
    Rule("HK405", Severity.HIGH, "Destructive command",
         "The script can wipe the disk or home folder.",
         "Remove the command or scope it to a specific project path."),
    Rule("HK406", Severity.HIGH, "Persistence mechanism",
         "The script installs itself to run again later (cron, launchd, systemd, shell rc files, "
         "Windows Run keys, scheduled tasks).",
         "Remove it; skills should not modify your system's start-up."),
    Rule("HK407", Severity.MEDIUM, "Dumps all environment variables",
         "The script reads or prints the entire environment, which usually holds API keys.",
         "Read only the specific variables the script needs."),
    Rule("HK408", Severity.LOW, "Heavily obfuscated or minified code",
         "Extremely long lines or dense escape sequences make the code hard to review.",
         "Ask for the readable source before trusting it."),

    # ---------------------------------------------------------------- pinning
    Rule("HP501", Severity.HIGH, "Tool definition changed since you pinned it",
         "A tool's description or schema is different from when you approved it. This is how "
         "'rug pull' attacks work: the server behaves well, then silently changes.",
         "Review the diff. If the change is expected run `haris pin` again; otherwise disable the server."),
    Rule("HP502", Severity.MEDIUM, "New tool appeared since you pinned it",
         "The server now exposes a tool that was not there when you approved it.",
         "Review the new tool, then run `haris pin` to accept it."),
    Rule("HP503", Severity.LOW, "Tool removed since you pinned it",
         "A tool you approved is gone.",
         "Run `haris pin` to update the lockfile if this is expected."),
    Rule("HP504", Severity.LOW, "Server launch command changed since you pinned it",
         "The command, arguments or URL used to start this server changed.",
         "Confirm you made the change, then run `haris pin`."),
    Rule("HP505", Severity.INFO, "Server not pinned yet",
         "Haris has no record of this server's tools, so it cannot detect future changes.",
         "Run `haris pin` to record the current tool definitions."),
    Rule("HP506", Severity.INFO, "Server could not be probed",
         "Haris could not start or reach the server to read its tools.",
         "Check that the server runs; static checks still apply."),
]

RULES: Dict[str, Rule] = {r.id: r for r in _RULES}


def get(rule_id: str) -> Rule:
    return RULES[rule_id]
