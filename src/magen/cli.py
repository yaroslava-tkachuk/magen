"""magen: command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata

from . import __version__, leaks, risk, scan

MAX_LINE = 2000
# Letters that render as nothing: a server named with them would be invisible.
BLANK = set("\u115f\u1160\u3164\uffa0\u2800\u180e\u17b4\u17b5\u034f")


def clean(text) -> str:
    """Nothing from a file reaches the terminal without this: secrets and emails masked, and every
    control, format, invisible or line-breaking character (escape codes, bidi tricks, newlines that
    could forge report lines, lone surrogates) replaced with '?'."""
    text = leaks.redact(str(text), MAX_LINE)
    text = text.encode("utf-8", "replace").decode("utf-8", "replace")
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "️":                       # emoji variation selector: harmless, keeps our icons
            out.append(ch)
        elif cat in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") or (cat == "Zs" and ch != " ") or ch in BLANK:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _short(path: str, home: str) -> str:
    home = home.rstrip(os.sep)
    if path == home:
        return "~"
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def _scope(scope: str, home: str) -> str:
    return "project:" + _short(scope[len("project:"):], home) if scope.startswith("project:") else scope


def _when(days, history) -> str:
    if days is None:
        return f"not used in the last {history} days"
    if days == 0:
        return "last used today"
    if days == 1:
        return "last used yesterday"
    return f"last used {days} days ago"


def render(rep: scan.Report, home: str, verbose: bool = False) -> str:
    I = risk.ICON
    c = rep.counts
    out = ["", "🛡️  Magen scan", ""]
    acc = rep.account or {}
    who = ", ".join(x for x in (acc.get("email"), acc.get("organization")) if x)
    out.append(f"Claude account on this computer user: {who or 'not logged in to Claude Code'}")
    out.append("(servers and rules belong to this computer user; claude.ai connectors to the Claude account)")
    out.append(f"History: Claude Code keeps {rep.history_days} days of history (cleanupPeriodDays), "
               f"so 'not used' means not in the last {rep.history_days} days")
    out.append("")

    out.append(f"MCP servers and connectors ({len(rep.servers)})")
    if not rep.servers:
        out.append("  none found")
    for s in rep.servers:
        where = s.scope if s.scope.startswith(("claude.ai", "other")) else \
            f"{_scope(s.scope, home)}, {_short(s.source, home)}"
        if s.never_used_connector:
            out.append(f"  ❓ {s.name}  ({where})  connected at some point, not used in the last {rep.history_days} days")
            out.append(f"      do you still need it? If not, disconnect it: {scan.DISCONNECT_HINT}")
            continue
        when = _when(s.days_unused, rep.history_days)
        flag = "  💤 unused" if s in rep.unused else ""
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

    allow = [r for r in rep.rules if r.kind in ("setting", "allow")]
    out.append(f"Allowed without asking ({len(allow)})")
    if not allow:
        out.append("  none")
    for r in allow:
        out.append(f"  {I[r.level]} {r.rule}  ({_short(r.source, home)})")
        out.append(f"      {r.why}")
    others = [r for r in rep.rules if r.kind in ("ask", "deny")]
    if others and verbose:
        out.append("")
        out.append("Ask / deny rules")
        for r in others:
            out.append(f"  {r.kind}: {r.rule}  ({_short(r.source, home)})")
    out.append("")

    out.append(f"Summary: {I[risk.RED]} {c[risk.RED]}  {I[risk.YELLOW]} {c[risk.YELLOW]}  "
               f"{I[risk.GREEN]} {c[risk.GREEN]}  {I[risk.UNKNOWN]} {c[risk.UNKNOWN]}   "
               f"🔑 {rep.secret_count} plain-text secrets   💤 {len(rep.unused)} unused "
               f"(≥{rep.unused_days} days)   ❓ {len(rep.never_used)} connected, not used")
    if c[risk.RED] or rep.secret_count:
        out.append("Start with the 🔑 and 🔴 lines. Nothing was changed: Magen only looked.")
    elif rep.unused or rep.never_used:
        out.append("No red flags. Have a look at the 💤 and ❓ ones. Nothing was changed: Magen only looked.")
    else:
        out.append("Looking good. Nothing was changed: Magen only looked.")
    out.append("")
    return "\n".join(clean(line) for line in out)


def _quiet_broken_pipe():
    """`magen scan | head` closes the pipe early: stop quietly instead of printing a traceback."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(fd, sys.stdout.fileno())
    except (OSError, ValueError):
        pass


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
        text = json.dumps(scan.to_dict(rep), indent=2, ensure_ascii=True)  # ascii: no raw control codes
    else:
        text = render(rep, a.home, a.verbose)
    try:
        print(text)
        sys.stdout.flush()
    except BrokenPipeError:
        _quiet_broken_pipe()
    return 0


if __name__ == "__main__":
    sys.exit(main())
