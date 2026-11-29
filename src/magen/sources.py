"""Where Claude keeps permissions on this machine. Read-only: Magen never writes here (in v0.1).

Everything here is per *computer user* (your home folder), not per Claude account:
whoever is logged in to Claude on this user account shares these files. claude.ai connectors
are the exception: they belong to the Claude account, so Magen only sees them through use.
"""

from __future__ import annotations

import glob
import json
import os
import re
import stat
from dataclasses import dataclass, field
from urllib.parse import urlsplit  # parsing only, no network

MAX_CONFIG = 50 * 1024 * 1024   # skip config files bigger than this (no real config is)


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
    kind: str              # allow | ask | deny
    source: str


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _regular_file(path: str) -> bool:
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode)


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


def _target(cfg: dict) -> str:
    url = cfg.get("url")
    if isinstance(url, str) and url:
        try:
            return urlsplit(url).hostname or "?"
        except ValueError:
            return "?"
    cmd = cfg.get("command")
    if isinstance(cmd, str) and cmd.strip():
        return os.path.basename(cmd.split()[0])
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


def _rules_from(path):
    perms = _d(_d(_load(path)).get("permissions"))
    out = []
    for kind in ("allow", "ask", "deny"):
        items = perms.get(kind)
        if isinstance(items, list):
            out += [Rule(r, kind, path) for r in items if isinstance(r, str) and r.strip()]
    return out


def account(home: str) -> dict:
    """Which Claude account Claude Code is logged in with here (masked, for screenshots)."""
    acc = _d(_d(_load(os.path.join(home, ".claude.json"))).get("oauthAccount"))
    email = acc.get("emailAddress")
    masked = ""
    if isinstance(email, str) and "@" in email:
        user, _, dom = email.partition("@")
        masked = (user[:1] + "•••@" + dom) if user else "•••@" + dom
    org = acc.get("organizationName")
    from .leaks import redact
    return {"email": masked, "organization": redact(org) if isinstance(org, str) else ""}


def discover(home: str, extra_projects=()) -> tuple[list[Server], list[Rule], list[str]]:
    """Everything Magen can see. Returns (servers, rules, files_read)."""
    servers, rules, read = [], [], []
    claude_json = os.path.join(home, ".claude.json")
    data = _load(claude_json)
    projects = [p for p in extra_projects if isinstance(p, str)]
    if data is not None:
        read.append(claude_json)
        data = _d(data)
        servers += _servers_from(data.get("mcpServers"), claude_json, "user")
        for path, proj in _d(data.get("projects")).items():
            if not isinstance(path, str) or not path or "\x00" in path:
                continue
            servers += _servers_from(_d(proj).get("mcpServers"), claude_json, f"project:{path}")
            projects.append(path)

    for name in ("settings.json", "settings.local.json"):
        p = os.path.join(home, ".claude", name)
        if _regular_file(p):
            read.append(p)
            rules += _rules_from(p)

    for proj in dict.fromkeys(projects):  # keep order, no repeats
        for name in ("settings.json", "settings.local.json"):
            p = os.path.join(proj, ".claude", name)
            if _regular_file(p):
                read.append(p)
                rules += _rules_from(p)
        mcp = os.path.join(proj, ".mcp.json")
        d = _load(mcp)
        if d is not None:
            read.append(mcp)
            servers += _servers_from(_d(d).get("mcpServers"), mcp, f"project:{proj}")

    desktop = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    d = _load(desktop)
    if d is not None:
        read.append(desktop)
        servers += _servers_from(_d(d).get("mcpServers"), desktop, "desktop")
    return servers, rules, read


def transcripts(home: str) -> list[str]:
    try:
        paths = glob.glob(os.path.join(glob.escape(home), ".claude", "projects", "*", "*.jsonl"))
    except (OSError, RecursionError):
        return []
    return [p for p in paths if _regular_file(p)]


def tool_usage(home: str) -> dict[str, str]:
    """Last time each MCP tool was called, from Claude Code's local transcripts.
    {'mcp__server__tool': '2026-11-12T20:09:45.522Z'}"""
    last: dict[str, str] = {}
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
                    if not isinstance(ts, str):
                        continue
                    content = _d(d.get("message")).get("content")
                    if not isinstance(content, list):
                        continue
                    for c in content:
                        if isinstance(c, dict) and c.get("type") == "tool_use":
                            n = c.get("name")
                            if isinstance(n, str) and n.startswith("mcp__") and len(n) > 5 and ts > last.get(n, ""):
                                last[n] = ts
            except OSError:
                continue
    return last
