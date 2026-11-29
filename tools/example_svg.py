"""Render `magen scan` text output as a colored SVG for the README (GitHub can't color code blocks).

Usage:  magen scan --home <demo home> --days 14 | python tools/example_svg.py "magen scan --days 14" > docs/example.svg
Only Magen's own labels are colored, the same rules as the terminal colors.
"""
import html
import re
import sys

COLORS = {"red": "#ff7b72", "yellow": "#d29922", "green": "#3fb950", "?": "#8b949e", "ask": "#79c0ff",
          "unclear": "#8b949e"}
LABEL = re.compile(r"^(  )\[(red|yellow|green|\?|ask)\]")
SUMMARY = re.compile(r"(?<=[ :])(red|yellow|green|unclear)(?= \d)")
FG, BG, FONT, LH, CW, PAD = "#e6edf3", "#0d1117", 14, 21, 8.9, 20


def spans(line):
    """(text, color) pieces of one line."""
    m = LABEL.match(line)
    if m:
        return [(m.group(1), FG), ("[" + m.group(2) + "]", COLORS[m.group(2)]), (line[m.end():], FG)]
    if line.startswith("Summary: "):
        out, pos = [], 0
        for m in SUMMARY.finditer(line):
            out += [(line[pos:m.start()], FG), (m.group(1), COLORS[m.group(1)])]
            pos = m.end()
        return out + [(line[pos:], FG)]
    return [(line, FG)]


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "magen scan"
    body = sys.stdin.read().strip("\n").split("\n")
    lines = ["$ " + cmd, ""] + body
    width = int(max(len(l) for l in lines) * CW + 2 * PAD)
    height = len(lines) * LH + 2 * PAD
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
           f'<rect width="100%" height="100%" rx="8" fill="{BG}"/>',
           f'<g font-family="Menlo, Consolas, &apos;DejaVu Sans Mono&apos;, monospace" font-size="{FONT}" xml:space="preserve">']
    for i, line in enumerate(lines):
        y = PAD + (i + 1) * LH - 6
        # non-breaking spaces: SVG renderers would otherwise collapse the column alignment
        tsp = "".join(f'<tspan fill="{c}">{html.escape(t).replace(" ", "&#160;")}</tspan>' for t, c in spans(line) if t)
        out.append(f'<text x="{PAD}" y="{y}">{tsp}</text>')
    out += ["</g>", "</svg>"]
    print("\n".join(out))


if __name__ == "__main__":
    main()
