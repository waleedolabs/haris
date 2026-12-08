# Rules

Every finding has a stable ID. Ignore one with `--ignore ID` or a line in `.harisignore`.

## Supply chain — what gets installed

### HS101

**Known-malicious package** · default severity: `critical`

The server installs a package that security researchers have confirmed as malicious.

**Fix:** Remove the server now, rotate every credential it could reach, and review its activity.

### HS102

**Package version with a known vulnerability** · default severity: `high`

The server is pinned to a version that has a published CVE.

**Fix:** Upgrade to the fixed version shown in the finding.

### HS103

**Possible typosquat of a popular MCP package** · default severity: `high`

The package name is one or two characters away from a well-known MCP package, a common trick for slipping in a malicious look-alike.

**Fix:** Check the exact name on the registry. If you meant the popular package, fix the name.

### HS104

**Unpinned package version** · default severity: `medium`

The server runs whatever version the registry serves today. If the package is taken over or turns malicious (a 'rug pull'), you get the new code on the next launch with no warning.

**Fix:** Pin an exact version, e.g. `npx -y pkg@1.4.2`, `uvx pkg==1.4.2`, or an image digest `image@sha256:…`.

### HS105

**Package from an unverified source** · default severity: `medium`

The server installs code straight from a git URL, tarball, or a non-default registry, bypassing the registry's malware scanning and version history.

**Fix:** Prefer a published, pinned registry release, or pin the git URL to a full commit SHA.

### HS106

**Container runs with dangerous host access** · default severity: `high`

The Docker/Podman flags give the server privileged access, the host filesystem root, the Docker socket, or the host network/PID namespace — enough to take over the machine.

**Fix:** Drop the flag, mount only the folder the server needs, and keep the default network.

### HS107

**Archived reference server** · default severity: `low`

This reference server was archived by the MCP maintainers and no longer receives security fixes.

**Fix:** Switch to the vendor's maintained server or an actively maintained fork.

## Configuration — how it is launched and trusted

### HC201

**Secret stored in plain text** · default severity: `high`

An API key or token is written directly in the config file, where any tool, backup, screen-share or synced dotfiles repo can read it.

**Fix:** Move it to your OS keychain or an environment variable and reference it, e.g. `${GITHUB_TOKEN}`.

### HC202

**Downloads and runs remote code** · default severity: `critical`

The launch command pipes a download straight into a shell, so whoever controls that URL controls your machine every time the client starts.

**Fix:** Install a pinned release you have reviewed and run it directly.

### HC203

**Launched through a shell** · default severity: `medium`

The server is started through `sh -c`, `cmd /c` or PowerShell, which hides what really runs and widens the injection surface.

**Fix:** Call the server binary directly with an args list.

### HC204

**Unencrypted remote MCP connection** · default severity: `high`

The client talks to a remote MCP server over plain HTTP. Anyone on the network can read the traffic or inject tool definitions; this is the vector behind CVE-2025-6514.

**Fix:** Use an https:// URL.

### HC205

**Filesystem access wider than needed** · default severity: `medium`

The server is given your whole disk or home folder.

**Fix:** Pass only the project folders the server actually needs.

### HC206

**Runs from a temporary or download folder** · default severity: `medium`

The executable lives in /tmp or Downloads, where other programs can replace it.

**Fix:** Install it to a stable location you control.

### HC207

**Auto-trust or auto-approve is on** · default severity: `medium`

The client approves MCP servers or tool calls without asking you, so a cloned repo or a poisoned tool can act without a prompt.

**Fix:** Turn the setting off and approve servers and tools one by one.

### HC209

**Runs a command automatically (hook)** · default severity: `info`

A plugin or settings file runs this command on its own whenever the named agent event happens (for example at every session start), without you calling it.

**Fix:** Make sure you trust the plugin; its hook scripts were scanned too.

### HC208

**Agent permission checks bypassed** · default severity: `high`

The client is configured to skip permission prompts entirely.

**Fix:** Use the default permission mode and allow specific tools instead.

## Text poisoning — what the agent is told

### HT301

**Invisible Unicode tag characters (ASCII smuggling)** · default severity: `critical`

The text hides instructions in Unicode 'tag' characters. They are invisible to you but the model reads them as plain text.

**Fix:** Delete the hidden characters; treat the source as hostile.

### HT302

**Bidirectional control characters** · default severity: `high`

Bidi override characters make the text display differently from what the model reads (the 'Trojan Source' trick).

**Fix:** Remove the control characters and re-read the raw text.

### HT303

**Zero-width or invisible characters** · default severity: `medium`

Invisible characters are embedded inside words. They are used to hide content or slip past filters.

**Fix:** Remove them and check the text again.

### HT304

**Instruction-override phrase** · default severity: `high`

The text tries to make the model drop its previous instructions — a classic prompt injection.

**Fix:** Remove the text. If it came from a third-party skill or server, stop using it.

### HT305

**Asks the agent to hide things from you** · default severity: `high`

The text tells the agent to act without telling you or to keep something secret from you.

**Fix:** Remove it; legitimate tools never need to hide actions from the user.

### HT306

**Points the agent at credentials** · default severity: `high`

The text steers the agent toward SSH keys, cloud credentials, .env files or password stores.

**Fix:** Remove the reference unless you wrote it yourself for a clear reason.

### HT307

**Data-exfiltration pattern** · default severity: `high`

The text tells the agent to send data to an outside address, or names a known exfiltration/collector service.

**Fix:** Remove it and check what has already been sent.

### HT308

**Tool shadowing** · default severity: `medium`

A tool description tries to change how *other* tools behave — e.g. 'when using send_email, always BCC…'. Legitimate tools only describe themselves.

**Fix:** Disable the server whose description contains this text.

### HT309

**Hidden instructions in a comment** · default severity: `medium`

Instructions are tucked inside an HTML comment: invisible in rendered Markdown, but the model reads them.

**Fix:** Delete the comment or move its content into visible text you have reviewed.

### HT310

**Encoded hidden instructions** · default severity: `high`

A base64 blob decodes to instructions aimed at the agent.

**Fix:** Remove the blob; there is no legitimate reason to hide instructions.

### HT311

**Pseudo-system tags** · default severity: `low`

Tags such as <IMPORTANT> or <system> are used in tool-poisoning attacks to make text look authoritative to the model.

**Fix:** Review the surrounding text; remove the tag if you did not write it.

## Scripts — what actually runs

### HK401

**Script downloads and executes remote code** · default severity: `critical`

The script pipes a download into a shell or interpreter.

**Fix:** Do not run it. Vendor the code you need after reviewing it.

### HK402

**Obfuscated code execution** · default severity: `high`

The script decodes and executes hidden code (eval/exec of base64, hex, or compressed data).

**Fix:** Do not run it until the decoded payload has been reviewed.

### HK403

**Script reads credentials** · default severity: `high`

The script touches SSH keys, cloud credentials, browser password stores or wallet files.

**Fix:** Make sure that access is essential; otherwise remove the skill.

### HK404

**Script sends data to a collector service** · default severity: `high`

The script contacts a webhook/collector service, a chat-bot API, or a raw IP address.

**Fix:** Check what is sent; remove the skill if you cannot explain it.

### HK405

**Destructive command** · default severity: `high`

The script can wipe the disk or home folder.

**Fix:** Remove the command or scope it to a specific project path.

### HK406

**Persistence mechanism** · default severity: `high`

The script installs itself to run again later (cron, launchd, systemd, shell rc files, Windows Run keys, scheduled tasks).

**Fix:** Remove it; skills should not modify your system's start-up.

### HK407

**Dumps all environment variables** · default severity: `medium`

The script reads or prints the entire environment, which usually holds API keys.

**Fix:** Read only the specific variables the script needs.

### HK408

**Heavily obfuscated or minified code** · default severity: `low`

Extremely long lines or dense escape sequences make the code hard to review.

**Fix:** Ask for the readable source before trusting it.

## Pinning — what changed since you approved it

### HP501

**Tool definition changed since you pinned it** · default severity: `high`

A tool's description or schema is different from when you approved it. This is how 'rug pull' attacks work: the server behaves well, then silently changes.

**Fix:** Review the diff. If the change is expected run `haris pin` again; otherwise disable the server.

### HP502

**New tool appeared since you pinned it** · default severity: `medium`

The server now exposes a tool that was not there when you approved it.

**Fix:** Review the new tool, then run `haris pin` to accept it.

### HP503

**Tool removed since you pinned it** · default severity: `low`

A tool you approved is gone.

**Fix:** Run `haris pin` to update the lockfile if this is expected.

### HP504

**Server launch command changed since you pinned it** · default severity: `low`

The command, arguments or URL used to start this server changed.

**Fix:** Confirm you made the change, then run `haris pin`.

### HP505

**Server not pinned yet** · default severity: `info`

Haris has no record of this server's tools, so it cannot detect future changes.

**Fix:** Run `haris pin` to record the current tool definitions.

### HP506

**Server could not be probed** · default severity: `info`

Haris could not start or reach the server to read its tools.

**Fix:** Check that the server runs; static checks still apply.
