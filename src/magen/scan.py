"""magen scan: one picture of everything your AI agent is allowed to do."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from . import leaks, risk, sources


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


@dataclass
class RuleReport:
    rule: str
    kind: str
    source: str
    level: str
    why: str


@dataclass
class Report:
    servers: list
    rules: list
    files_read: list
    unused_days: int
    account: dict = field(default_factory=dict)

    @property
    def counts(self):
        c = {risk.RED: 0, risk.YELLOW: 0, risk.GREEN: 0, risk.UNKNOWN: 0}
        for s in self.servers:
            c[s.level] += 1
        for r in self.rules:
            if r.kind == "allow":
                c[r.level] += 1
        return c

    @property
    def secret_count(self):
        return sum(len(s.secrets) for s in self.servers)

    @property
    def unused(self):
        return [s for s in self.servers if s.days_unused is not None and s.days_unused >= self.unused_days]


def _split(tool_name: str):
    rest = tool_name[len("mcp__"):]
    server, _, tool = rest.partition("__")
    return server, tool


def _days_since(ts: str, now: dt.datetime):
    try:
        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, (now - t).days)


def run(home: str, now: dt.datetime | None = None, unused_days: int = 30, extra_projects=()) -> Report:
    now = now or dt.datetime.now(dt.timezone.utc)
    servers, rules, read = sources.discover(home, extra_projects)
    usage = sources.tool_usage(home)

    by_key: dict[str, list] = {}
    for tool_name, ts in usage.items():
        key, tool = _split(tool_name)
        by_key.setdefault(key, []).append((tool, ts))

    reports, seen = [], set()
    for s in servers:
        tools = {t: (risk.tool_level(t), ts) for t, ts in by_key.get(s.key, [])}
        seen.add(s.key)
        reports.append(_server_report(leaks.redact(s.name), s.scope, s.source, s.transport, s.target, tools,
                                      leaks.find_in_server(s.config), now))
    # Servers that are not in any local config but were used: claude.ai connectors, plugins.
    for key, items in sorted(by_key.items()):
        if key in seen:
            continue
        tools = {t: (risk.tool_level(t), ts) for t, ts in items}
        scope = "claude.ai" if key.startswith("claude_ai_") else "other (seen in use)"
        name = key[len("claude_ai_"):] if key.startswith("claude_ai_") else key
        reports.append(_server_report(name, scope, "Claude Code transcripts", "remote", "", tools, [], now))

    rule_reports = []
    for r in rules:
        level, why = risk.rule_level(r.rule)
        if leaks.looks_secret("", r.rule):
            level, why = risk.RED, "contains what looks like a secret in plain text"
        rule_reports.append(RuleReport(leaks.redact(r.rule), r.kind, r.source, level, leaks.redact(why)))

    reports.sort(key=lambda x: (-risk.ORDER[x.level], x.name.lower()))
    rule_reports.sort(key=lambda x: (x.kind != "allow", -risk.ORDER[x.level], x.rule))
    return Report(reports, rule_reports, read, unused_days, sources.account(home))


def _server_report(name, scope, source, transport, target, tools, secrets, now):
    last = max((ts for _, ts in tools.values()), default="")
    level = risk.worst(l for l, _ in tools.values())
    if secrets:
        level = risk.RED  # a key in plain text is red no matter what the tools do
    return ServerReport(name, scope, source, transport, target, level, tools, last,
                        _days_since(last, now) if last else None, secrets)


def to_dict(rep: Report) -> dict:
    return {
        "summary": {**rep.counts, "plaintext_secrets": rep.secret_count, "unused": len(rep.unused)},
        "servers": [{"name": s.name, "scope": s.scope, "source": s.source, "transport": s.transport,
                     "target": s.target, "level": s.level, "last_used": s.last_used or None,
                     "days_unused": s.days_unused, "plaintext_secrets": s.secrets,
                     "tools": {t: {"level": l, "last_used": ts} for t, (l, ts) in sorted(s.tools.items())}}
                    for s in rep.servers],
        "rules": [{"rule": r.rule, "kind": r.kind, "source": r.source, "level": r.level, "why": r.why}
                  for r in rep.rules],
        "files_read": rep.files_read,
        "claude_account": rep.account,
    }
