# Security

Found a bypass, a false negative on a real attack, or a vulnerability in Haris itself?
Please open a private security advisory on GitHub instead of a public issue.

Haris never sends data anywhere. Static scans only read files. `--probe` starts the
servers you already configured, exactly as your AI client does — so only use it on
configs you would launch anyway.

## Hardening built in

- Untrusted text is sanitised before it reaches your terminal or Markdown summaries (no ANSI/OSC escapes, no bidi,
  no hidden characters, no injected links, images or HTML).
- Credentials are masked in every finding and every format (text, JSON, SARIF, Markdown, `haris list`).
- Project scans do not follow symlinks that leave the project, and never open FIFOs, sockets or devices.
- Every pattern is bounded; scans stay linear on hostile multi-megabyte files.
- `--probe` never starts servers defined inside a scanned folder unless you pass `--trust-project`, caps message
  size at 16 MB and schema depth at 40, and only speaks http(s).
- A `.harisignore` inside a scanned folder cannot hide critical findings, and what it hides is reported.
- Zero runtime dependencies.
