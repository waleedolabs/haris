"""Render a coloured `haris` run as an SVG terminal window for the README.

usage: python scripts/render_demo.py OUTPUT.svg [haris args...]
"""

import html
import os
import re
import subprocess
import sys

PALETTE = {"31": "#ff6b6b", "32": "#5fd38d", "33": "#f5c542", "34": "#6cb6ff", "35": "#d891ef",
           "36": "#56d4dd", "37": "#e6edf3", "2": "#7d8590"}
BADGE_BG = {"41": "#d1242f", "43": "#d4a72c", "44": "#2f6feb", "45": "#8250df", "42": "#2da44e", "100": "#57606a"}
SGR = re.compile(r"\x1b\[([0-9;]*)m")
LINE_H, CHAR_W, PAD = 19, 8.4, 18


def spans(line):
    state = {"fg": "#e6edf3", "bg": None, "bold": False}
    pos, out = 0, []
    for m in SGR.finditer(line):
        if m.start() > pos:
            out.append((line[pos:m.start()], dict(state)))
        for code in (m.group(1) or "0").split(";"):
            if code in ("0", ""):
                state = {"fg": "#e6edf3", "bg": None, "bold": False}
            elif code == "1":
                state["bold"] = True
            elif code in PALETTE:
                state["fg"] = PALETTE[code]
            elif code in BADGE_BG:
                state["bg"] = BADGE_BG[code]
            elif code in ("97",):
                state["fg"] = "#ffffff"
            elif code == "30":
                state["fg"] = "#111111"
        pos = m.end()
    if pos < len(line):
        out.append((line[pos:], dict(state)))
    return out


def main():
    out_path, args = sys.argv[1], sys.argv[2:]
    env = dict(os.environ, FORCE_COLOR="1", COLUMNS="100")
    text = subprocess.run([sys.executable, "-m", "haris", *args], capture_output=True, text=True, env=env).stdout
    lines = ["$ haris " + " ".join(args)] + text.rstrip("\n").splitlines()
    width = int(102 * CHAR_W + PAD * 2)
    height = int(len(lines) * LINE_H + PAD * 2 + 34)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
             f'<rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>',
             '<circle cx="20" cy="18" r="6" fill="#ff5f57"/><circle cx="40" cy="18" r="6" fill="#febc2e"/>'
             '<circle cx="60" cy="18" r="6" fill="#28c840"/>',
             '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14">']
    for i, line in enumerate(lines):
        y = PAD + 34 + i * LINE_H
        x = PAD
        if i == 0:
            parts.append(f'<text x="{x}" y="{y}" fill="#7d8590">{html.escape(line)}</text>')
            continue
        for chunk, st in spans(line):
            if not st["bg"]:
                lead = len(chunk) - len(chunk.lstrip(" "))
                x += lead * CHAR_W
                chunk = chunk[lead:]
                if not chunk:
                    continue
            w = len(chunk) * CHAR_W
            if st["bg"]:
                parts.append(f'<rect x="{x:.1f}" y="{y - 14}" width="{w:.1f}" height="18" rx="3" fill="{st["bg"]}"/>')
            weight = ' font-weight="700"' if st["bold"] else ""
            parts.append(f'<text x="{x:.1f}" y="{y}" fill="{st["fg"]}"{weight} xml:space="preserve" '
                         f'textLength="{w:.1f}" lengthAdjust="spacingAndGlyphs">{html.escape(chunk)}</text>')
            x += w
    parts.append("</g></svg>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts))


if __name__ == "__main__":
    main()
