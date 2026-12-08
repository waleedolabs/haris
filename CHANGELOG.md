# Changelog

## 0.1.0 — first release (2026-12-08)
- Claude Code plugin: silent session-start check, `/haris:scan` skill, agent-safe report that never passes hostile text to Claude, `--claude` mode.
- Plugins are read the way Claude Code loads them; plugin hooks and their scripts are checked.
- Finds MCP configs for Claude Desktop & Code, Cursor, VS Code, Windsurf, Cline, Roo, Gemini CLI, Codex, Zed, Continue, Amazon Q, opencode, plus Claude plugins and Desktop extensions.
- 41 rules across supply chain, configuration, text poisoning, skill scripts and rug-pull pinning.
- `--probe` reads live tool definitions over stdio and Streamable HTTP; `haris pin` records them.
- Text, JSON, SARIF and Markdown reports; GitHub Action; zero dependencies.
- Server code started through `cmd`, PowerShell or shell launchers is scanned, with the scripts beside it.
- Self-hardening: output sanitising, secret redaction in every format, symlink containment, FIFO-safe reads, bounded regexes, safe-by-default probing, untrusted ignore files cannot hide critical findings.
