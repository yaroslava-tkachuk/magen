"""Risk levels: what a tool or permission rule can do, in plain words."""

from __future__ import annotations

import re

RED, YELLOW, GREEN, UNKNOWN = "red", "yellow", "green", "unknown"
ORDER = {RED: 3, UNKNOWN: 2, YELLOW: 1, GREEN: 0}
ICON = {RED: "[red]   ", YELLOW: "[yellow]", GREEN: "[green] ", UNKNOWN: "[?]     "}

# Verbs found in tool names. Checked red first, then yellow, then green.
RED_WORDS = {"send", "reply", "forward", "post", "publish", "share", "delete", "trash", "remove", "rm",
             "destroy", "drop", "purge", "wipe", "erase", "overwrite", "truncate", "pay", "purchase", "charge",
             "transfer", "refund", "submit", "approve", "execute", "exec", "run", "shell", "eval",
             "evaluate", "deploy", "push", "merge", "invite", "kill", "terminate", "stop", "shutdown",
             "revoke", "grant", "transact", "withdraw", "sendmail", "tweet", "broadcast", "upload"}
RED_PREFIXES = ("send", "delete", "remove", "publish", "execute", "terminate", "destroy", "erase", "wipe",
                "purge", "transfer", "forward", "overwrite", "kill", "revoke")
YELLOW_WORDS = {"create", "update", "edit", "write", "add", "set", "move", "rename", "label", "modify",
                "insert", "patch", "put", "apply", "mark", "save", "draft", "comment", "archive", "assign",
                "close", "open", "enable", "disable", "batch", "replace", "change", "install", "configure",
                "restore", "copy", "sync", "import", "schedule", "start", "restart", "unlabel"}
GREEN_WORDS = {"get", "list", "read", "search", "fetch", "query", "find", "view", "describe", "show",
               "lookup", "check", "count", "download", "export", "guide", "status", "inspect", "browse"}

PLAIN = {RED: "can act for you outside: send, delete, pay or run things",
         YELLOW: "can change things: create, edit, move",
         GREEN: "can only look: read, list, search",
         UNKNOWN: "not sure what it can do: its tools weren't used in the history Magen can see, or their names don't say"}

# Claude Code built-in tools in permission rules.
BUILTIN = {"Read": GREEN, "Glob": GREEN, "Grep": GREEN, "LS": GREEN, "TodoWrite": GREEN,
           "WebSearch": GREEN, "Edit": YELLOW, "MultiEdit": YELLOW, "Write": YELLOW,
           "NotebookEdit": YELLOW, "WebFetch": YELLOW, "Bash": RED}

RISKY = {"rm", "curl", "wget", "ssh", "scp", "sftp", "rsync", "sudo", "su", "doas", "chmod", "chown",
         "dd", "mkfs", "nc", "ncat", "telnet", "ftp", "kill", "killall", "pkill", "osascript", "open",
         "launchctl", "crontab", "security", "mv", "truncate", "shred", "sshpass", "mysql", "psql",
         "defaults", "networksetup", "diskutil", "tee", "cp", "ln"}
# Programs that can run any other command: allowing them is like allowing everything.
ANY_COMMAND = {"bash", "sh", "zsh", "fish", "dash", "ksh", "pwsh", "powershell", "cmd", "python", "node",
               "deno", "bun", "bunx", "perl", "ruby", "php", "lua", "eval", "exec", "xargs", "env", "find",
               "npx", "uvx", "pipx", "nohup", "watch", "make", "awk", "gawk", "sed", "docker", "podman",
               "kubectl", "ssh-agent", "source", ".", "osascript", "script", "expect", "parallel"}
# Programs that are safe for some subcommands and dangerous for others: allowed bare = dangerous.
SUBCOMMANDS = {"git": {"push", "config", "clean", "reset", "rm", "filter-branch", "update-ref", "credential",
                       "submodule", "remote", "send-email", "daemon", "gc", "checkout", "restore", "stash"},
               "npm": {"publish", "run", "exec", "install", "i", "ci", "uninstall", "unpublish", "x", "start", "test"},
               "pnpm": {"publish", "run", "exec", "dlx", "install", "add"}, "yarn": {"publish", "run", "dlx", "add"},
               "pip": {"install", "uninstall", "download"}, "uv": {"run", "pip", "tool", "add"},
               "poetry": {"run", "publish", "add"}, "cargo": {"run", "publish", "install"},
               "gh": {"api", "pr", "repo", "release", "secret", "auth", "workflow", "run", "gist"},
               "aws": set(), "gcloud": set(), "az": set(), "terraform": {"apply", "destroy"},
               "brew": {"install", "uninstall"}, "go": {"run", "install", "generate"},
               "docker": set(), "kubectl": set(), "heroku": set(), "vercel": set(), "fly": set()}
WRAPPERS = {"command", "builtin", "nice", "ionice", "timeout", "stdbuf", "caffeinate", "time", "nohup",
            "arch", "chroot", "flock", "unbuffer", "chrt", "taskset", "setsid", "doas", "sudo", "su"}


def _words(name: str) -> list[str]:
    # split snake_case, kebab-case and camelCase into lowercase words
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", name[:300])
    return [w for w in re.split(r"[^A-Za-z]+", name.lower()) if w]


def tool_level(tool: str) -> str:
    """Risk of one tool, from the verbs in its name."""
    words = _words(tool) if isinstance(tool, str) else []
    if any(w in RED_WORDS or w.startswith(RED_PREFIXES) for w in words):
        return RED
    if any(w in YELLOW_WORDS for w in words):
        return YELLOW
    if any(w in GREEN_WORDS for w in words):
        return GREEN
    return UNKNOWN


def worst(levels) -> str:
    levels = list(levels)
    return max(levels, key=ORDER.get) if levels else UNKNOWN


def _program(words: list[str]) -> tuple[str, list[str]]:
    """Skip VAR=value prefixes and wrappers like `timeout 5`; return (program, rest)."""
    i = 0
    while i < len(words):
        w = words[i].lstrip("\\").strip("'\"")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w):
            i += 1
            continue
        name = w.rsplit("/", 1)[-1]
        if name in WRAPPERS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", words[i])):
                i += 1
            continue
        prog = re.sub(r"[\d.]+$", "", name) or name   # python3.12 -> python, pip3 -> pip
        return prog, words[i + 1:]
    return "", []


def _bash(arg: str) -> tuple[str, str]:
    cmd = re.sub(r":\*$", "", arg).strip()
    if cmd in ("", "*", ":*"):
        return RED, "allows ANY shell command without asking"
    if any(c in cmd for c in (";", "&&", "||", "|", "`", "$(", ">", "<", "\n")):
        return RED, "chains several commands or redirects output, so it allows more than it looks"
    words = cmd.split()
    prog, rest = _program(words)
    if not prog:
        return RED, "allows ANY shell command without asking"
    if "*" in prog or "?" in prog:
        return RED, "a wildcard as the program matches almost any command"
    if prog in ANY_COMMAND:
        return RED, f"'{prog}' can run any other command, so this allows almost anything"
    if prog in RISKY:
        return RED, f"allows '{prog}' without asking"
    # When in doubt: a risky program anywhere in the command (after wrappers we don't fully parse)
    names = {re.sub(r"[\d.]+$", "", w.lstrip("\\").strip("'\"").rsplit("/", 1)[-1]) for w in words}
    hidden = sorted((names & (RISKY | ANY_COMMAND)) - {prog})
    if hidden and prog not in SUBCOMMANDS:
        return RED, f"'{hidden[0]}' appears in the command, so it may run without asking"
    if prog in SUBCOMMANDS:
        if not rest or rest[0] == "*":
            return RED, f"allows every '{prog}' command, including risky ones"
        if rest[0].startswith("-"):
            return RED, f"options before the '{prog}' command can change what runs"
        risky = SUBCOMMANDS[prog]
        if not risky or rest[0] in risky:
            return RED, f"allows '{prog} {rest[0]}' without asking"
        return YELLOW, f"allows '{prog} {rest[0]}' without asking"
    return YELLOW, f"allows the shell command '{prog}' without asking"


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
        if len(parts) <= 2 or parts[-1] in ("", "*") or "*" in parts[-1]:
            return RED, "allows every tool of this server, now and in the future"
        lvl = tool_level(parts[-1])
        return lvl, PLAIN[lvl]
    if tool == "Bash":
        return _bash(arg)
    if tool in BUILTIN:
        lvl = BUILTIN[tool]
        if tool == "WebFetch":
            return lvl, "can reach the internet (a possible way out for your data)"
        return lvl, PLAIN[lvl]
    return UNKNOWN, PLAIN[UNKNOWN]
