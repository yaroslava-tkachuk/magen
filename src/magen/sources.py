"""Where Claude keeps permissions on this machine. Read-only: Magen never writes here.

Everything here is per *computer user* (your home folder), not per Claude account:
whoever is logged in to Claude on this user account shares these files. claude.ai connectors
are the exception: they belong to the Claude account, so Magen sees them only through
Claude Code's "ever connected" list and its history.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat
from dataclasses import dataclass, field
from urllib.parse import urlsplit  # parsing only, no network

MAX_CONFIG = 50 * 1024 * 1024   # skip config files bigger than this (no real config is)
UTC = dt.timezone.utc


@dataclass
class Server:
    name: str
    source: str            # file it was found in
    scope: str             # user | project:<path> | desktop
    transport: str = ""    # stdio | http | sse
    target: str = ""       # program name or host only: never arguments, paths or queries
    config: dict = field(default_factory=dict, repr=False)

    @property
    def key(self) -> str:
        """The name as it appears in tool names: mcp__<key>__<tool>."""
        return re.sub(r"[^A-Za-z0-9_-]", "_", self.name)


@dataclass
class Rule:
    rule: str
    kind: str              # allow | ask | deny | setting
    source: str
    level: str = ""        # only for kind == "setting"
    why: str = ""


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _regular_file(path: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def _load(path: str):
    """JSON from a regular file, or None. Never blocks on pipes/devices, never raises."""
    if not _regular_file(path):
        return None
    try:
        if os.path.getsize(path) > MAX_CONFIG:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError, RecursionError, MemoryError):
        return None


def _real(path: str) -> str:
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def parse_time(ts) -> dt.datetime | None:
    """ISO time from a transcript, as an aware UTC datetime; None if it isn't one.
    Works on Python 3.9 (no 'Z', fractions of any length)."""
    if not isinstance(ts, str) or len(ts) > 64:
        return None
    s = ts.strip().replace("Z", "+00:00").replace("z", "+00:00")
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s)
    try:
        t = dt.datetime.fromisoformat(s)
    except (ValueError, TypeError, OverflowError):
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    try:
        return t.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _target(cfg: dict) -> str:
    url = cfg.get("url")
    if isinstance(url, str) and url:
        try:
            return urlsplit(url[:2000]).hostname or "?"
        except ValueError:
            return "?"
    cmd = cfg.get("command")
    if isinstance(cmd, str):
        for tok in cmd.split():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):   # skip TOKEN=... prefixes
                return os.path.basename(tok)
    return ""


def _servers_from(block, source, scope):
    out = []
    for name, cfg in _d(block).items():
        if not isinstance(cfg, dict) or not isinstance(name, str):
            continue
        t = cfg.get("type")
        transport = t if isinstance(t, str) and t else (
            "stdio" if cfg.get("command") else "http" if cfg.get("url") else "")
        out.append(Server(name, source, scope, transport, _target(cfg), cfg))
    return out


def _settings_rules(data, path) -> list[Rule]:
    data = _d(data)
    perms = _d(data.get("permissions"))
    out = []
    for kind in ("allow", "ask", "deny"):
        items = perms.get(kind)
        if isinstance(items, list):
            out += [Rule(r, kind, path) for r in items if isinstance(r, str) and r.strip()]
    mode = perms.get("defaultMode", data.get("defaultMode"))
    if mode == "bypassPermissions":
        out.append(Rule("defaultMode: bypassPermissions", "setting", path, "red",
                        "Claude never asks: every tool runs without your OK"))
    elif mode == "acceptEdits":
        out.append(Rule("defaultMode: acceptEdits", "setting", path, "yellow",
                        "file edits are accepted without asking"))
    if data.get("enableAllProjectMcpServers") is True:
        out.append(Rule("enableAllProjectMcpServers: true", "setting", path, "red",
                        "any project's .mcp.json servers start without asking, even in a repo you just cloned"))
    if data.get("skipDangerousModePermissionPrompt") is True:
        out.append(Rule("skipDangerousModePermissionPrompt: true", "setting", path, "yellow",
                        "the warning before bypass mode is switched off"))
    hooks = _d(data.get("hooks"))
    if hooks:
        out.append(Rule(f"hooks: {', '.join(sorted(str(k) for k in hooks)[:8])}", "setting", path, "yellow",
                        "runs commands automatically on Claude events: check you know what they do"))
    return out


def account(home: str, data=None) -> dict:
    """Which Claude account Claude Code is logged in with here (masked, for screenshots)."""
    from .leaks import redact
    if data is None:
        data = _load(os.path.join(home, ".claude.json"))
    acc = _d(_d(data).get("oauthAccount"))
    email = acc.get("emailAddress")
    masked = ""
    if isinstance(email, str) and "@" in email:
        user, _, dom = email.partition("@")
        masked = redact((user[:1] + "•••@" + dom) if user else "•••@" + dom, 120)
    org = acc.get("organizationName")
    return {"email": masked, "organization": redact(org, 120) if isinstance(org, str) else ""}


def ever_connected(data) -> list[str]:
    """claude.ai connectors Claude Code has connected at some point (names like 'claude.ai Gmail')."""
    items = _d(data).get("claudeAiMcpEverConnected")
    return [x for x in items if isinstance(x, str) and x.strip()] if isinstance(items, list) else []


def discover(home: str, extra_projects=()):
    """Everything Magen can see. Returns (servers, rules, files_read, claude_json_data)."""
    servers, rules, read = [], [], []
    seen_files = set()

    def settings(path):
        real = _real(path)
        if real in seen_files:
            return
        data = _load(path)
        if data is None:
            return
        seen_files.add(real)
        read.append(path)
        rules.extend(_settings_rules(data, path))

    claude_json = os.path.join(home, ".claude.json")
    data = _load(claude_json)
    projects = [p for p in extra_projects if isinstance(p, str)]
    if data is not None:
        read.append(claude_json)
        data = _d(data)
        servers += _servers_from(data.get("mcpServers"), claude_json, "user")
        for path, proj in _d(data.get("projects")).items():
            if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
                continue
            proj = _d(proj)
            servers += _servers_from(proj.get("mcpServers"), claude_json, f"project:{path}")
            tools = proj.get("allowedTools")
            if isinstance(tools, list):
                rules += [Rule(t, "allow", claude_json) for t in tools if isinstance(t, str) and t.strip()]
            projects.append(path)

    for name in ("settings.json", "settings.local.json"):
        settings(os.path.join(home, ".claude", name))

    seen_projects = set()
    for proj in projects:
        real = _real(proj)
        if real in seen_projects:
            continue
        seen_projects.add(real)
        for name in ("settings.json", "settings.local.json"):
            settings(os.path.join(proj, ".claude", name))
        mcp = os.path.join(proj, ".mcp.json")
        if _real(mcp) in seen_files:
            continue
        d = _load(mcp)
        if d is not None:
            seen_files.add(_real(mcp))
            read.append(mcp)
            servers += _servers_from(_d(d).get("mcpServers"), mcp, f"project:{proj}")

    desktop = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    d = _load(desktop)
    if d is not None:
        read.append(desktop)
        servers += _servers_from(_d(d).get("mcpServers"), desktop, "desktop")
    return servers, rules, read, data


def transcripts(home: str) -> list[str]:
    """All Claude Code transcripts, including subagents' (projects/<p>/<session>/subagents/*.jsonl)."""
    root = os.path.join(home, ".claude", "projects")
    out = []
    try:
        for dirpath, dirnames, files in os.walk(root, followlinks=False):
            if dirpath.count(os.sep) - root.count(os.sep) > 6:
                dirnames[:] = []
            for f in files:
                if f.endswith(".jsonl"):
                    p = os.path.join(dirpath, f)
                    if _regular_file(p):
                        out.append(p)
    except (OSError, RecursionError):
        pass
    return out


def tool_usage(home: str) -> dict[str, str]:
    """Last time each MCP tool was called, from Claude Code's local transcripts.
    {'mcp__server__tool': '2026-11-12T20:09:45.522Z'} (the original text of the latest real time)."""
    last: dict[str, tuple] = {}
    for path in transcripts(home):
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            try:
                for line in f:
                    if '"mcp__' not in line or '"tool_use"' not in line:
                        continue  # fast skip: most lines have no MCP calls
                    try:
                        d = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if not isinstance(d, dict):
                        continue
                    ts = d.get("timestamp")
                    t = parse_time(ts)
                    if t is None:
                        continue
                    content = _d(d.get("message")).get("content")
                    if not isinstance(content, list):
                        continue
                    for c in content:
                        if isinstance(c, dict) and c.get("type") == "tool_use":
                            n = c.get("name")
                            if isinstance(n, str) and n.startswith("mcp__") and len(n) > 5:
                                if n not in last or t > last[n][0]:
                                    last[n] = (t, ts)
            except OSError:
                continue
    return {n: ts for n, (_, ts) in last.items()}
