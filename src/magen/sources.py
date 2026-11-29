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
    secret: bool = False   # a plain-text secret sits here (location only, never the value)


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _regular_file(path: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def kind_of(path: str) -> str:
    """What a non-regular 'file' really is, in plain words."""
    try:
        m = os.stat(path).st_mode
    except (OSError, ValueError):
        return "not readable"
    if stat.S_ISFIFO(m):
        return "a pipe"
    if stat.S_ISDIR(m):
        return "a folder"
    if stat.S_ISCHR(m) or stat.S_ISBLK(m):
        return "a device"
    if stat.S_ISSOCK(m):
        return "a socket"
    return "not a regular file"


def _odd(path: str) -> bool:
    """Exists, but is not a regular file: a pipe, folder, device or socket where a file should be."""
    try:
        return os.path.lexists(path) and not _regular_file(path) and not (
            os.path.islink(path) and not os.path.exists(path))   # a dangling link is just missing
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


def _settings_rules(data, path, project=False) -> list[Rule]:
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
        from .leaks import looks_secret, rule_has_secret
        from .risk import ORDER, RED, YELLOW, _bash
        cmds = []
        for groups in hooks.values():
            for g in groups if isinstance(groups, list) else []:
                for h in _d(g).get("hooks") or [] if isinstance(_d(g).get("hooks"), list) else []:
                    c = _d(h).get("command")
                    if isinstance(c, str) and c.strip():
                        cmds.append(c[:4096])
        level, why = YELLOW, "runs commands automatically on Claude events: check you know what they do"
        for c in cmds:
            lv, reason = _bash(c)
            if ORDER[lv] > ORDER[level]:
                level, why = lv, "a hook runs without asking: " + reason
        if project:
            level, why = RED, "a project (maybe a cloned repo) runs commands on your machine through hooks"
        names = ", ".join(sorted(str(k) for k in hooks)[:8])
        out.append(Rule(f"hooks: {names}", "setting", path, level, why))
        if any(rule_has_secret(c) or looks_secret("", c) for c in cmds):
            out.append(Rule(f"hooks: {names} (command)", "setting", path, RED,
                            "secret: a hook command contains a password or key in plain text", True))
    env = _d(data.get("env"))
    if env:
        from .leaks import looks_secret, redact
        for k, v in env.items():
            if looks_secret(k, v):
                out.append(Rule(f"env.{redact(str(k), 60)}", "setting", path, "red",
                                "secret in plain text in settings env: move it to your keychain", True))
    return out


def history_days(home: str) -> int:
    """How many days of history Claude Code keeps (cleanupPeriodDays, default 30)."""
    v = _d(_load(os.path.join(home, ".claude", "settings.json"))).get("cleanupPeriodDays")
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v < 100_000 else 30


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
    servers, rules, read, skipped = [], [], [], []
    seen_files = set()

    def load(path):
        if _odd(path):
            if path not in skipped:
                skipped.append(path)
            return None
        return _load(path)

    def settings(path, project=False):
        real = _real(path)
        if real in seen_files:
            return
        data = load(path)
        if data is None:
            return
        seen_files.add(real)
        read.append(path)
        rules.extend(_settings_rules(data, path, project))

    claude_json = os.path.join(home, ".claude.json")
    data = load(claude_json)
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
            settings(os.path.join(proj, ".claude", name), project=True)
        mcp = os.path.join(proj, ".mcp.json")
        if _real(mcp) in seen_files:
            continue
        d = load(mcp)
        if d is not None:
            seen_files.add(_real(mcp))
            read.append(mcp)
            servers += _servers_from(_d(d).get("mcpServers"), mcp, f"project:{proj}")

    desktop = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    d = load(desktop)
    if d is not None:
        read.append(desktop)
        servers += _servers_from(_d(d).get("mcpServers"), desktop, "desktop")
    return servers, rules, read, data, skipped


def transcripts(home: str, skipped=None) -> list[str]:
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
                    elif skipped is not None and _odd(p):
                        skipped.append(p)
    except (OSError, RecursionError):
        pass
    return out


def tool_usage(home: str, now: dt.datetime | None = None) -> dict[str, str]:
    """Last time each MCP tool was called, from Claude Code's local transcripts.
    {'mcp__server__tool': '2026-11-12T20:09:45.522Z'} (the original text of the latest real time)."""
    last: dict[str, tuple] = {}
    latest_ok = (now or dt.datetime.now(UTC)) + dt.timedelta(days=1)   # ignore clock-skewed or corrupt times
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
                    if t is None or t > latest_ok:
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
