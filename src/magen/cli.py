"""magen: command line."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

from . import __version__, leaks, risk, scan

# Control characters (escape codes, bells, carriage returns, C1 codes) could rewrite the
# user's terminal if a config or transcript contains them. Nothing from a file reaches the
# terminal without going through clean().
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text) -> str:
    return _CONTROL.sub("?", leaks.redact(str(text)))


def _short(path: str, home: str) -> str:
    return "~" + path[len(home):] if path.startswith(home) else path


def render(rep: scan.Report, home: str, verbose: bool = False) -> str:
    I = risk.ICON
    c = rep.counts
    out = ["", "🛡️  Magen scan", ""]
    acc = rep.account or {}
    who = ", ".join(x for x in (acc.get("email"), acc.get("organization")) if x)
    out.append(f"Claude account on this computer user: {who or 'not logged in to Claude Code'}")
    out.append("(MCP servers and rules belong to this computer user; claude.ai connectors to the Claude account)")
    out.append("")

    out.append(f"MCP servers and connectors ({len(rep.servers)})")
    if not rep.servers:
        out.append("  none found")
    for s in rep.servers:
        when = (f"last used {s.days_unused} days ago" if s.days_unused is not None else "never used here")
        flag = "  💤 unused" if s in rep.unused else ""
        where = s.scope if s.scope.startswith(("claude.ai", "other")) else f"{s.scope}, {_short(s.source, home)}"
        out.append(f"  {I[s.level]} {s.name}  ({where})  {when}{flag}")
        out.append(f"      {risk.PLAIN[s.level]}")
        reds = sorted(t for t, (l, _) in s.tools.items() if l == risk.RED)
        if reds:
            out.append(f"      🔴 tools: {', '.join(reds)}")
        for loc in s.secrets:
            out.append(f"      🔑 plain-text secret in {loc}: move it to your keychain")
        if verbose:
            for t, (l, ts) in sorted(s.tools.items()):
                out.append(f"        {I[l]} {t}  {ts[:10]}")
    out.append("")

    allow = [r for r in rep.rules if r.kind == "allow"]
    out.append(f"Allowed without asking ({len(allow)})")
    if not allow:
        out.append("  none")
    for r in allow:
        out.append(f"  {I[r.level]} {r.rule}  ({_short(r.source, home)})")
        out.append(f"      {r.why}")
    others = [r for r in rep.rules if r.kind != "allow"]
    if others and verbose:
        out.append("")
        out.append("Ask / deny rules")
        for r in others:
            out.append(f"  {r.kind}: {r.rule}  ({_short(r.source, home)})")
    out.append("")

    out.append(f"Summary: {I[risk.RED]} {c[risk.RED]}  {I[risk.YELLOW]} {c[risk.YELLOW]}  "
               f"{I[risk.GREEN]} {c[risk.GREEN]}  {I[risk.UNKNOWN]} {c[risk.UNKNOWN]}   "
               f"🔑 {rep.secret_count} plain-text secrets   💤 {len(rep.unused)} unused "
               f"(≥{rep.unused_days} days)")
    if c[risk.RED] or rep.secret_count:
        out.append("Start with the 🔴 and 🔑 lines. Nothing was changed: Magen only looked.")
    else:
        out.append("Looking good. Nothing was changed: Magen only looked.")
    out.append("")
    return "\n".join(clean(line) for line in out)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="magen", description="A shield for your AI agent's permissions.")
    p.add_argument("--version", action="version", version=f"magen {__version__}")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="show everything your agent is allowed to do")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--days", type=int, default=30, help="call a server unused after N days (default 30)")
    s.add_argument("--verbose", "-v", action="store_true", help="show every tool")
    s.add_argument("--project", action="append", default=[], help="also scan this project folder")
    s.add_argument("--home", default=os.path.expanduser("~"), help=argparse.SUPPRESS)
    a = p.parse_args(argv)

    if a.cmd != "scan":
        p.print_help()
        return 0
    rep = scan.run(a.home, unused_days=a.days, extra_projects=[os.path.abspath(x) for x in a.project])
    if a.json:
        print(json.dumps(scan.to_dict(rep), indent=2, ensure_ascii=True))  # ascii: no raw control codes
    else:
        print(render(rep, a.home, a.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())
