"""magen scan: one picture of everything your AI agent is allowed to do."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field

from . import leaks, risk, sources

DISCONNECT_HINT = "claude.ai > Settings > Connectors"


@dataclass
class ServerReport:
    name: str
    scope: str
    source: str
    transport: str
    target: str
    level: str
    tools: dict = field(default_factory=dict)      # tool -> (level, last_used)
    last_used: str = ""
    days_unused: int | None = None
    secrets: list = field(default_factory=list)   # locations only, never values
    never_used_connector: bool = False             # AC12: connected at some point, never used here


@dataclass
class RuleReport:
    rule: str
    kind: str
    source: str
    level: str
    why: str
    secret: bool = False


@dataclass
class Report:
    servers: list
    rules: list
    files_read: list
    unused_days: int
    account: dict = field(default_factory=dict)
    history_days: int = 30
    skipped: list = field(default_factory=list)   # (path, kind): not regular files, not read

    @property
    def counts(self):
        c = {risk.RED: 0, risk.YELLOW: 0, risk.GREEN: 0, risk.UNKNOWN: 0}
        for s in self.servers:
            if not s.never_used_connector:      # "connected, not used" has its own count
                c[s.level] += 1
        for r in self.rules:
            if r.kind in ("allow", "setting"):
                c[r.level] += 1
        return c

    @property
    def secret_count(self):
        return sum(len(s.secrets) for s in self.servers) + sum(1 for r in self.rules if r.secret)

    @property
    def unused(self):
        """Last use N+ days ago, or no use at all in the history window when that window covers N days
        (60 days unused looks the same as 31 once Claude Code has deleted the older history)."""
        return [s for s in self.servers if not s.never_used_connector and (
            (s.days_unused is not None and s.days_unused >= self.unused_days)
            or (s.days_unused is None and self.history_days >= self.unused_days))]

    @property
    def never_used(self):
        return [s for s in self.servers if s.never_used_connector]


def _split(tool_name: str):
    rest = tool_name[len("mcp__"):]
    server, _, tool = rest.partition("__")
    return server, tool


def _days_since(ts: str, now: dt.datetime):
    """Calendar days (UTC) since ts; None if ts isn't a time."""
    t = sources.parse_time(ts)
    if t is None:
        return None
    try:
        return max(0, (now.astimezone(dt.timezone.utc).date() - t.date()).days)
    except (ValueError, OverflowError):
        return None


def _connector_key(name: str) -> tuple[str, str]:
    """'claude.ai Gmail' -> ('claude_ai_Gmail', 'Gmail'): the key used in tool names, and a display name."""
    key = re.sub(r"[^A-Za-z0-9_-]", "_", name.strip())
    shown = re.sub(r"^claude\.ai\s*", "", name.strip()).strip()
    return key, shown


def run(home: str, now: dt.datetime | None = None, unused_days: int = 30, extra_projects=()) -> Report:
    now = now or dt.datetime.now(dt.timezone.utc)
    servers, rules, read, data, skipped = sources.discover(home, extra_projects)
    sources.transcripts(home, skipped)
    usage = sources.tool_usage(home, now)
    shown_names = {}
    for n in sources.ever_connected(data):
        k, shown = _connector_key(n)
        if shown:
            shown_names[k] = shown

    by_key: dict[str, list] = {}
    for tool_name, ts in usage.items():
        key, tool = _split(tool_name)
        by_key.setdefault(key, []).append((tool, ts))

    reports, seen = [], set()
    for s in servers:
        tools = {t: (risk.tool_level(t), ts) for t, ts in by_key.get(s.key, [])}
        seen.add(s.key)
        reports.append(_server_report(s.name, s.scope, s.source, s.transport, s.target, tools,
                                      leaks.find_in_server(s.config), now))
    # Servers that are not in any local config but were used: claude.ai connectors, plugins.
    for key, items in sorted(by_key.items()):
        if key in seen:
            continue
        seen.add(key)
        tools = {t: (risk.tool_level(t), ts) for t, ts in items}
        scope = "claude.ai" if key.startswith("claude_ai_") else "other (seen in use)"
        name = shown_names.get(key) or (key[len("claude_ai_"):].replace("_", " ") if key.startswith("claude_ai_") else key)
        reports.append(_server_report(name, scope, "Claude Code history", "remote", "", tools, [], now))
    # AC12: connectors connected at some point but never used here.
    for name in sources.ever_connected(data):
        key, shown = _connector_key(name)
        if key in seen or not shown:
            continue
        seen.add(key)
        r = _server_report(shown, "claude.ai", "~/.claude.json (ever connected)", "remote", "", {}, [], now)
        r.never_used_connector = True
        reports.append(r)

    rule_reports = []
    for r in rules:
        secret = r.secret
        if r.kind == "setting":
            level, why = r.level, r.why
        else:
            level, why = risk.rule_level(r.rule)
        shown = r.rule
        if r.kind != "setting" and (leaks.rule_has_secret(r.rule) or leaks.looks_secret("", r.rule)):
            level, why = risk.RED, "secret: contains a password or key in plain text (hidden here), remove this rule"
            shown, secret = _rule_without_secret(r.rule), True
        rule_reports.append(RuleReport(leaks.redact(shown), r.kind, r.source, level, leaks.redact(why), secret))

    reports.sort(key=lambda x: (x.never_used_connector, -risk.ORDER[x.level], x.name.lower()))
    rule_reports.sort(key=lambda x: (x.kind not in ("setting", "allow"), -risk.ORDER[x.level], x.rule))
    odd = [(p, sources.kind_of(p)) for p in dict.fromkeys(skipped)]
    return Report(reports, rule_reports, read, unused_days, sources.account(home, data), sources.history_days(home),
                  odd)


def _rule_without_secret(rule: str) -> str:
    """Show only the tool and program of a rule that holds a secret: 'Bash(mysql …)'."""
    m = re.match(r"([A-Za-z_][\w*-]*)\(?", rule)
    tool = m.group(1) if m else "rule"
    if tool == "Bash":
        prog, _ = risk._program(re.sub(r"^Bash\(|\)$", "", rule).split()[:20])
        return f"Bash({prog or '?'} …)"
    return f"{tool}(…)"


def _server_report(name, scope, source, transport, target, tools, secrets, now):
    def r(x):
        return leaks.redact(x)
    tools = {r(t): (l, ts) for t, (l, ts) in tools.items()}
    last, best = "", None
    for _, ts in tools.values():
        t = sources.parse_time(ts)
        if t is not None and (best is None or t > best):
            best, last = t, ts
    level = risk.worst(l for l, _ in tools.values())
    if secrets:
        level = risk.RED  # a key in plain text is red no matter what the tools do
    return ServerReport(r(name), r(scope), r(source), r(transport), r(target), level, tools, last,
                        _days_since(last, now) if last else None, secrets)


def _scrub(x):
    """Every string that leaves Magen goes through redact (JSON included)."""
    if isinstance(x, str):
        return leaks.redact(x)
    if isinstance(x, dict):
        return {_scrub(k): _scrub(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_scrub(v) for v in x]
    return x


def to_dict(rep: Report) -> dict:
    return _scrub({
        "summary": {**rep.counts, "plaintext_secrets": rep.secret_count, "unused": len(rep.unused),
                    "never_used_connectors": len(rep.never_used), "history_days": rep.history_days},
        "servers": [{"name": s.name, "scope": s.scope, "source": s.source, "transport": s.transport,
                     "target": s.target, "level": s.level, "last_used": s.last_used or None,
                     "days_unused": s.days_unused, "plaintext_secrets": s.secrets,
                     "never_used_connector": s.never_used_connector,
                     "tools": {t: {"level": l, "last_used": ts} for t, (l, ts) in sorted(s.tools.items())}}
                    for s in rep.servers],
        "rules": [{"rule": r.rule, "kind": r.kind, "source": r.source, "level": r.level, "why": r.why}
                  for r in rep.rules],
        "files_read": rep.files_read,
        "skipped": [{"path": p, "is": k} for p, k in rep.skipped],
        "claude_account": rep.account,
    })
