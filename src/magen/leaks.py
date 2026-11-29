"""Find secrets written in plain text in agent configs. Values are never returned or printed."""

from __future__ import annotations

import re
from urllib.parse import urlsplit  # parsing only: urllib.parse has no network code

SECRET_NAME = re.compile(r"(api[_-]?key|apikey|token|secret|passw(or)?d|\bpat\b|auth|credential|private[_-]?key|bearer|cookie|session)",
                         re.IGNORECASE)
# Well-known key shapes.
SECRET_SHAPE = re.compile(
    r"(sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)")
BEARER = re.compile(r"(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
KV = re.compile(r"((?:api[_-]?key|apikey|token|secret|passw(?:or)?d|access[_-]?token|key|auth)\s*[=:]\s*)([^\s&'\"]{8,})",
                re.IGNORECASE)
USERINFO = re.compile(r"(://)[^/@\s]+@")
REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^op://|^keychain:")  # ${VAR}, 1Password refs
MASK = "•••"
EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")


def _random_looking(s: str) -> bool:
    """A long token mixing letters and digits, like a key (e.g. in a URL path)."""
    return (len(s) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", s) is not None
            and re.search(r"[A-Za-z]", s) is not None and re.search(r"\d", s) is not None)


def looks_secret(name, value) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if not v or REFERENCE.match(v):
        return False
    if SECRET_SHAPE.search(v) or BEARER.search(v) or KV.search(v):
        return True
    name = name if isinstance(name, str) else ""
    if SECRET_NAME.search(name) and len(v) >= 8 and v.lower() not in ("true", "false", "none", "null"):
        return True
    return False


def url_secrets(url: str) -> list[str]:
    found = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return ["url (could not be read)"]
    if parts.password or (parts.username and "@" in parts.netloc):
        found.append("url (user:password in the address)")
    if re.search(r"(^|&)[^=&]*(key|token|secret|sig|auth|password)[^=&]*=[^&]{8,}", parts.query, re.I):
        found.append("url (key in the query string)")
    if any(SECRET_SHAPE.search(seg) or _random_looking(seg) for seg in parts.path.split("/")):
        found.append("url (key in the path)")
    return found


def find_in_server(cfg) -> list[str]:
    """Where in one MCP server config a plain-text secret sits, e.g. ['env.GITHUB_TOKEN'].
    Only the location is returned, never the value."""
    if not isinstance(cfg, dict):
        return []
    found = []
    for section in ("env", "headers"):
        block = cfg.get(section)
        if isinstance(block, dict):
            for k, v in block.items():
                if looks_secret(k, v):
                    found.append(f"{section}.{_safe_name(k)}")
    cmd = cfg.get("command")
    if isinstance(cmd, str) and any(looks_secret("", t) or SECRET_SHAPE.search(t) for t in [cmd] + cmd.split()):
        found.append("command")
    elif isinstance(cmd, str):
        toks = cmd.split()
        if any(SECRET_NAME.search(a) and a.startswith("-") and looks_secret(a, b) for a, b in zip(toks, toks[1:])):
            found.append("command")
    args = cfg.get("args")
    if isinstance(args, list):
        for i, a in enumerate(args):
            if not isinstance(a, str):
                continue
            prev = args[i - 1] if i and isinstance(args[i - 1], str) else ""
            if a.startswith("-") and "=" in a:
                k, _, v = a.partition("=")
                if looks_secret(k, v):
                    found.append(f"args[{i}]")
                    continue
            if looks_secret("", a) or (prev.startswith("-") and looks_secret(prev, a)):
                found.append(f"args[{i}]")
    url = cfg.get("url")
    if isinstance(url, str):
        found += url_secrets(url)
    return found


def redact(text: str) -> str:
    """Hide anything that looks like a secret in a string we are about to show."""
    if not isinstance(text, str):
        return ""
    text = SECRET_SHAPE.sub(MASK, text)
    text = BEARER.sub(lambda m: m.group(1) + " " + MASK, text)
    text = KV.sub(lambda m: m.group(1) + MASK, text)
    text = USERINFO.sub(r"\1" + MASK + "@", text)
    text = EMAIL.sub(lambda m: m.group(1) + MASK + "@" + m.group(2), text)  # emails: screenshots get shared
    text = re.sub(r"[A-Za-z0-9_-]{24,}", lambda m: MASK if _random_looking(m.group(0)) else m.group(0), text)
    return text


def _safe_name(k) -> str:
    return redact(str(k))[:60]
