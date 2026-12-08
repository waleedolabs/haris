"""Regenerate docs/rules.md from haris/rules.py."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from haris.rules import RULES  # noqa: E402

GROUPS = {"HS": "Supply chain — what gets installed", "HC": "Configuration — how it is launched and trusted",
          "HT": "Text poisoning — what the agent is told", "HK": "Scripts — what actually runs",
          "HP": "Pinning — what changed since you approved it"}

out = ["# Rules", "", "Every finding has a stable ID. Ignore one with `--ignore ID` or a line in `.harisignore`.", ""]
current = None
for r in RULES.values():
    if r.id[:2] != current:
        current = r.id[:2]
        out += [f"## {GROUPS[current]}", ""]
    out += [f"### {r.id}", "", f"**{r.title}** · default severity: `{r.severity.label}`", "", r.description, "",
            f"**Fix:** {r.fix}", ""]
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "rules.md")
with open(path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out))
print(f"wrote {path} ({len(RULES)} rules)")
