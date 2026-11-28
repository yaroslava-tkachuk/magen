"""Where Claude keeps permissions on this machine. Read-only: Magen never writes here (in v0.1)."""

from __future__ import annotations

import glob
import json
import os
import re
from dataclasses import dataclass, field


@dataclass
class Server:
    name: str
    source: str            # file it was found in, or "claude.ai (seen in use)"
    scope: str             # user | project:<path> | desktop | claude.ai
    transport: str = ""    # stdio | http | sse | remote
    target: str = ""       # command or url (never with secrets: see secrets.py)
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


def _load(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _servers_from(block, source, scope):
    out = []
    for name, cfg in (block or {}).items():
        if not isinstance(cfg, dict):
            continue
        transport = cfg.get("type") or ("stdio" if cfg.get("command") else "http" if cfg.get("url") else "")
        target = cfg.get("url") or " ".join([cfg.get("command") or ""] + [str(a) for a in (cfg.get("args") or [])][:2])
        target = re.sub(r"\?.*$", "?…", target.strip())  # never show query strings (keys hide there)
        out.append(Server(name, source, scope, transport, target, cfg))
    return out


def _rules_from(path):
    data = _load(path)
    perms = (data or {}).get("permissions") or {}
    return [Rule(r, kind, path) for kind in ("allow", "ask", "deny") for r in (perms.get(kind) or [])
            if isinstance(r, str)]


def discover(home: str, extra_projects=()) -> tuple[list[Server], list[Rule], list[str]]:
    """Everything Magen can see. Returns (servers, rules, files_read)."""
    servers, rules, read = [], [], []
    claude_json = os.path.join(home, ".claude.json")
    data = _load(claude_json)
    projects = list(extra_projects)
    if data is not None:
        read.append(claude_json)
        servers += _servers_from(data.get("mcpServers"), claude_json, "user")
        for path, proj in (data.get("projects") or {}).items():
            if isinstance(proj, dict):
                servers += _servers_from(proj.get("mcpServers"), claude_json, f"project:{path}")
            projects.append(path)

    for name in ("settings.json", "settings.local.json"):
        p = os.path.join(home, ".claude", name)
        if os.path.exists(p):
            read.append(p)
            rules += _rules_from(p)

    for proj in dict.fromkeys(projects):  # keep order, no repeats
        for name in ("settings.json", "settings.local.json"):
            p = os.path.join(proj, ".claude", name)
            if os.path.exists(p):
                read.append(p)
                rules += _rules_from(p)
        mcp = os.path.join(proj, ".mcp.json")
        d = _load(mcp)
        if d is not None:
            read.append(mcp)
            servers += _servers_from(d.get("mcpServers"), mcp, f"project:{proj}")

    desktop = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    d = _load(desktop)
    if d is not None:
        read.append(desktop)
        servers += _servers_from(d.get("mcpServers"), desktop, "desktop")
    return servers, rules, read


def transcripts(home: str) -> list[str]:
    return glob.glob(os.path.join(home, ".claude", "projects", "*", "*.jsonl"))


def tool_usage(home: str) -> dict[str, str]:
    """Last time each MCP tool was called, from Claude Code's local transcripts.
    {'mcp__server__tool': '2026-11-12T20:09:45.522Z'}"""
    last: dict[str, str] = {}
    for path in transcripts(home):
        try:
            f = open(path, encoding="utf-8", errors="ignore")
        except OSError:
            continue
        with f:
            for line in f:
                if '"mcp__' not in line or '"tool_use"' not in line:
                    continue  # fast skip: most lines have no MCP calls
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                ts = d.get("timestamp") or ""
                content = (d.get("message") or {}).get("content")
                if not isinstance(content, list):
                    continue
                for c in content:
                    if isinstance(c, dict) and c.get("type") == "tool_use":
                        n = c.get("name") or ""
                        if n.startswith("mcp__") and ts > last.get(n, ""):
                            last[n] = ts
    return last
