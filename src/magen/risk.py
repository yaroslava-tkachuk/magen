"""Risk levels: what a tool or permission rule can do, in plain words."""

from __future__ import annotations

import re

RED, YELLOW, GREEN, UNKNOWN = "red", "yellow", "green", "unknown"
ORDER = {RED: 3, UNKNOWN: 2, YELLOW: 1, GREEN: 0}
ICON = {RED: "🔴", YELLOW: "🟡", GREEN: "🟢", UNKNOWN: "⚪"}

# Verbs found in tool names. Checked red first, then yellow, then green.
RED_WORDS = ("send", "reply", "forward", "post", "publish", "share", "delete", "trash", "remove",
             "destroy", "drop", "purge", "pay", "purchase", "charge", "transfer", "refund",
             "execute", "exec", "run", "shell", "eval", "deploy", "push", "merge", "invite")
YELLOW_WORDS = ("create", "update", "edit", "write", "add", "set", "move", "rename", "label",
                "upload", "modify", "insert", "patch", "put", "apply", "mark", "save", "draft",
                "comment", "archive", "assign", "close", "open", "enable", "disable", "batch")
GREEN_WORDS = ("get", "list", "read", "search", "fetch", "query", "find", "view", "describe",
               "show", "lookup", "check", "count", "download", "export", "guide", "status")

PLAIN = {RED: "can act for you outside: send, delete, pay or run things",
         YELLOW: "can change things: create, edit, move",
         GREEN: "can only look: read, list, search",
         UNKNOWN: "not sure yet: Magen hasn't seen what it can do"}

# Claude Code built-in tools in permission rules.
BUILTIN = {"Read": GREEN, "Glob": GREEN, "Grep": GREEN, "LS": GREEN, "TodoWrite": GREEN,
           "WebSearch": GREEN, "Edit": YELLOW, "MultiEdit": YELLOW, "Write": YELLOW,
           "NotebookEdit": YELLOW, "WebFetch": YELLOW, "Bash": RED}

RISKY_SHELL = ("rm", "curl", "wget", "ssh", "scp", "sftp", "rsync", "sudo", "su", "doas", "chmod", "chown",
               "dd", "mkfs", "nc", "ncat", "telnet", "ftp", "git push", "npm publish", "pip install", "kill",
               "killall", "osascript", "open", "launchctl", "crontab", "security", "mv", "truncate", "shred")
# Programs that can run any other command: allowing them is like allowing everything.
ANY_COMMAND = ("bash", "sh", "zsh", "fish", "dash", "ksh", "python", "python3", "node", "deno", "bun",
               "perl", "ruby", "php", "lua", "eval", "exec", "xargs", "env", "find", "npx", "uvx", "pipx",
               "nohup", "time", "watch", "make", "awk", "sed", "git", "docker", "kubectl", "ssh-agent")


def _words(name: str) -> list[str]:
    # split snake_case, kebab-case and camelCase into lowercase words
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
    return [w for w in re.split(r"[^A-Za-z]+", name.lower()) if w]


def tool_level(tool: str) -> str:
    """Risk of one tool, from the verbs in its name."""
    words = _words(tool)
    for level, vocab in ((RED, RED_WORDS), (YELLOW, YELLOW_WORDS), (GREEN, GREEN_WORDS)):
        if any(w in vocab for w in words):
            return level
    return UNKNOWN


def worst(levels) -> str:
    levels = list(levels)
    return max(levels, key=ORDER.get) if levels else UNKNOWN


def rule_level(rule: str) -> tuple[str, str]:
    """Risk of a Claude Code permission rule like 'Bash(git status:*)' or 'mcp__github'.
    Returns (level, plain-language reason)."""
    if not isinstance(rule, str):
        return UNKNOWN, "unusual rule format"
    m = re.fullmatch(r"([A-Za-z_][\w*-]*)(?:\((.*)\))?", rule.strip(), re.DOTALL)
    if not m:
        return UNKNOWN, "unusual rule format"
    tool, arg = m.group(1), (m.group(2) or "").strip()
    if tool.startswith("mcp__"):
        parts = tool.split("__")
        if len(parts) <= 2 or parts[-1] in ("", "*"):
            return RED, "allows every tool of this server, now and in the future"
        lvl = tool_level(parts[-1])
        return lvl, PLAIN[lvl]
    if tool == "Bash":
        if arg in ("", "*", ":*"):
            return RED, "allows ANY shell command without asking"
        cmd = re.sub(r":\*$", "", arg).strip()
        words = cmd.split()
        if not words or words[0] in ("*", ":*"):
            return RED, "allows ANY shell command without asking"
        prog = words[0].rsplit("/", 1)[-1]           # /bin/rm -> rm
        two = " ".join([prog] + words[1:2])
        if prog in ANY_COMMAND and not (prog == "git" and len(words) > 1 and words[1] != "push"):
            return RED, f"'{prog}' can run any other command, so this allows almost anything"
        if prog in RISKY_SHELL or two in RISKY_SHELL or any(c in cmd for c in (";", "&&", "||", "|", "`", "$(")):
            return RED, f"allows '{prog}' without asking"
        return YELLOW, f"allows the shell command '{prog}' without asking"
    if tool in BUILTIN:
        lvl = BUILTIN[tool]
        if tool == "WebFetch":
            return lvl, "can reach the internet (a possible way out for your data)"
        return lvl, PLAIN[lvl]
    return UNKNOWN, PLAIN[UNKNOWN]
