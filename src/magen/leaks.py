"""Find secrets written in plain text in agent configs. Values are never returned or printed."""

from __future__ import annotations

import re

SECRET_NAME = re.compile(r"(api[_-]?key|token|secret|passw(or)?d|pat\b|auth|credential|private[_-]?key|bearer)",
                         re.IGNORECASE)
# Well-known key shapes (prefixes only; we never keep the match).
SECRET_SHAPE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)")
REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^op://|^keychain:")  # ${VAR}, 1Password refs


def looks_secret(name: str, value) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if not v or REFERENCE.match(v):
        return False
    if SECRET_SHAPE.search(v):
        return True
    if SECRET_NAME.search(name or "") and len(v) >= 8 and not v.lower() in ("true", "false", "none", "null"):
        return True
    return False


def find_in_server(cfg: dict) -> list[str]:
    """Where in one MCP server config a plain-text secret sits, e.g. ['env.GITHUB_TOKEN'].
    Only the location is returned, never the value."""
    found = []
    for section in ("env", "headers"):
        for k, v in (cfg.get(section) or {}).items():
            if looks_secret(k, v):
                found.append(f"{section}.{k}")
    args = cfg.get("args") or []
    for i, a in enumerate(args):
        if not isinstance(a, str):
            continue
        prev = args[i - 1] if i and isinstance(args[i - 1], str) else ""
        if "=" in a and a.startswith("-"):
            k, _, v = a.partition("=")
            if looks_secret(k, v):
                found.append(f"args[{i}]")
        elif SECRET_SHAPE.search(a) or (prev.startswith("-") and looks_secret(prev, a)):
            found.append(f"args[{i}]")
    url = cfg.get("url") or ""
    if isinstance(url, str) and re.search(r"[?&](key|token|api_key|apikey|access_token)=[^&]{8,}", url, re.I):
        found.append("url (key in the query string)")
    return found
