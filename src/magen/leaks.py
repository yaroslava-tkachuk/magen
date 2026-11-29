"""Find secrets written in plain text. Values are never returned or printed.

Every regex here starts with a lookbehind or a literal, so it runs in linear time even on
hostile megabyte-long strings (no ReDoS).
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlsplit  # parsing only: urllib.parse has no network code

MASK = "•••"
MAX_SHOW = 500        # longest string Magen ever shows
MAX_SCAN = 4_096      # longest string Magen ever runs patterns on

# Words in a *name* that mean "the value is a secret".
SECRET_WORDS = {"key", "apikey", "token", "secret", "password", "passwd", "pass", "pwd", "pat",
                "credential", "credentials", "privatekey", "bearer", "cookie", "authorization",
                "dsn", "passphrase", "signature", "sig"}
# Words in a name that mean "this is about a secret, not the secret itself".
NOT_SECRET_WORDS = {"file", "path", "dir", "folder", "mode", "max", "min", "limit", "count", "size",
                    "type", "name", "url", "enabled", "enable", "disable", "disabled", "id", "env", "var",
                    "length", "ttl", "timeout", "header", "prefix", "format", "location", "store", "helper"}

B = r"(?<![A-Za-z0-9_-])"   # "starts here", so each pattern is tried once per word, not once per letter
SECRET_SHAPE = re.compile(
    B + r"(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"
    r"|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{10,}"
    r"|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{10,}"
    r"|outlook\.office\.com/webhook/[A-Za-z0-9@/_-]{10,})")
BEARER = re.compile(r"(?i)" + B + r"(bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})")
KV = re.compile(r"(?i)" + B + r"((?:api[_-]?key|apikey|access[_-]?token|token|secret|passw(?:or)?d|pwd|pass|key|auth)"
                r"\s*[=:]\s*[\"']?)([^\s&'\")]{4,})")
DSN = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@")
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
USERINFO = re.compile(r"(://)[^/@\s]+@")
REFERENCE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
OTHER_REF = re.compile(r"^(op|keychain|vault|secret|env)://|^keychain:", re.I)
TOKENISH = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/=_.-]{16,}")

# Extra shapes that only appear in shell commands (allow rules are saved word for word).
RULE_SECRET = re.compile(
    r"(?<![A-Za-z])(?i:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[\w-]{0,40}\s*[=:]\s*[\"']?[^\s\"')*]{4,}"
    r"|(?<![A-Za-z-])--(?i:token|password|passwd|secret|api-?key|access-?token)[= ]+[\"']?[^\s\"')*-][^\s\"')*]{3,}"
    r"|(?<!\S)-u\s+[^\s:]*[A-Za-z][^\s:]*:[^\s)]+"                # curl -u user:pass (not -u 1000:1000)
    r"|(?<!\S)-p(?=\S*[a-z])(?=\S*[A-Z0-9])[^\s)]{3,}"              # mysql -pPASS (not -print, -pthread)
    r"|sshpass\s+-p\s*\S+"
    r"|(?<!\S)--pass(?:word)?[= ]\S+"
    r"|(?i:(?<![A-Za-z0-9_])[a-z0-9]{1,30}_(?:secret|token|password|passwd|key)[a-z0-9_]{0,30})\s+[\"']?[^\s\"')*-][^\s\"')*]{7,}")
ARG_SPLIT = re.compile(r"[\s='\":,;()]+")


def _words(name: str) -> list[str]:
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", name[:200])
    return [w for w in re.split(r"[^A-Za-z]+", name.lower()) if w]


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _kinds(p: str) -> int:
    return sum(bool(re.search(x, p)) for x in (r"[a-z]", r"[A-Z]", r"\d"))


def _change_rate(p: str) -> float:
    """How often the character kind (lower/upper/digit) switches: high for random keys,
    low for names like listRepositoryIssuesV2 or MyCoolApp2025Frontend."""
    cls = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in p if c.isalnum()]
    return sum(a != b for a, b in zip(cls, cls[1:])) / max(1, len(cls) - 1)


def _random_piece(p: str) -> bool:
    if len(p) < 16 or not p.isalnum() or not p.isascii():
        return False
    if re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", p):                      # hex token (not a 40-char git SHA)
        return len(p) >= 24 and len(p) != 40 and len(re.findall(r"\d", p)) >= 4 and len(re.findall(r"[a-fA-F]", p)) >= 4
    if re.fullmatch(r"[A-Z2-7]+", p):                                  # base32 (TOTP seeds)
        return len(re.findall(r"[2-7]", p)) >= 2 and _change_rate(p) >= 0.15
    return _kinds(p) == 3 and _change_rate(p) >= 0.45 and _entropy(p) >= 3.0


def random_looking(s: str) -> bool:
    """A key, not a name: some piece between - _ . / is long and random-looking."""
    core = s.strip("=~")
    if len(core) < 16 or not re.fullmatch(r"[A-Za-z0-9+/_.-]+", core):
        return False
    return any(_random_piece(p) for p in re.split(r"[-_./+]", core))   # paths are fine: their pieces are words


def _base64_with_slashes(t: str) -> bool:
    """AWS-style secrets: base64 with '/', several random-looking pieces (a path has word-like pieces)."""
    if len(t) < 30 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", t) or t.startswith("/") or "/" not in t:
        return False
    if _kinds(t) != 3:
        return False
    return sum(1 for p in t.split("/") if len(p) >= 6 and _change_rate(p) >= 0.4) >= 2


def _leet_password(t: str) -> bool:
    """S3cretPassw0rd: digits inside words, mixed case."""
    return (8 <= len(t) <= 64 and t.isalnum() and _kinds(t) == 3
            and len(re.findall(r"(?<=[A-Za-z])\d{1,2}(?=[A-Za-z])", t)) >= 2)


def _is_path_or_number(v: str) -> bool:
    return bool(re.fullmatch(r"[-+]?\d+(\.\d+)?", v)) or v.startswith(("/", "~/", "./", "../")) \
        or bool(re.match(r"^[A-Za-z]:\\", v))


def looks_secret(name, value) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()[:MAX_SCAN]
    if not v or OTHER_REF.match(v):
        return False
    had_ref = bool(REFERENCE.search(v))
    v2 = REFERENCE.sub("", v).strip()
    if not v2:
        return False
    if DSN.search(v2) or SECRET_SHAPE.search(v2) or BEARER.search(v2) or KV.search(v2):
        return True
    if had_ref or _is_path_or_number(v2) or v2.lower() in ("true", "false", "none", "null", "yes", "no"):
        return False
    words = set(_words(name)) if isinstance(name, str) else set()
    if words & SECRET_WORDS and not words & NOT_SECRET_WORDS and len(v2) >= 6:
        return True
    return random_looking(v2)


def rule_has_secret(rule: str) -> bool:
    """Shell commands saved as allow rules often contain passwords in many shapes."""
    if not isinstance(rule, str):
        return False
    r = REFERENCE.sub("", rule[:MAX_SCAN])
    if RULE_SECRET.search(r) or DSN.search(r) or SECRET_SHAPE.search(r) or BEARER.search(r):
        return True
    for url in re.findall(r"(?<![A-Za-z0-9])https?://[^\s'\")]{1,2000}", r):
        if url_secrets(url):
            return True
    for tok in ARG_SPLIT.split(r):
        tok = tok.strip("\\")
        if not tok or tok.startswith("-"):
            continue
        if "://" in tok or tok.startswith("http"):
            if url_secrets(tok if "://" in tok else "https://" + tok):
                return True
            continue
        if random_looking(tok) or _base64_with_slashes(tok) or _leet_password(tok):
            return True
        if "/" in tok and not tok.startswith(("/", "./", "~")) and any(_random_piece(p) for p in tok.split("/")):
            return True
    return False


def url_secrets(url: str) -> list[str]:
    found = []
    try:
        parts = urlsplit(url[:MAX_SCAN])
        password, username = parts.password, parts.username
    except ValueError:
        return ["url (could not be read)"]
    if password or (username and "@" in parts.netloc):
        found.append("url (user:password in the address)")
    if re.search(r"(?i)(?:^|&)[^=&]{0,60}(key|token|secret|sig|auth|password)[^=&]{0,60}=[^&]{8,}", parts.query):
        found.append("url (key in the query string)")
    if SECRET_SHAPE.search(parts.path) or any(SECRET_SHAPE.search(seg) or random_looking(seg) or _random_piece(seg)
                                       for seg in parts.path.split("/")):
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
                    found.append(f"{section}.{redact(str(k), 60)}")
    cmd = cfg.get("command")
    if isinstance(cmd, str):
        toks = cmd.split()
        if (any(looks_secret("", t) for t in toks)
                or any(a.startswith("-") and "=" in a and looks_secret(*a.split("=", 1)) for a in toks)
                or any(a.startswith("-") and looks_secret(a, b) for a, b in zip(toks, toks[1:]))
                or any("=" in t and looks_secret(*t.split("=", 1)) for t in toks)):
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
            if a.startswith("-"):
                continue
            if looks_secret("", a) or (prev.startswith("-") and looks_secret(prev, a)):
                found.append(f"args[{i}]")
    url = cfg.get("url")
    if isinstance(url, str):
        found += url_secrets(url)
    return found


def redact(text, limit: int = MAX_SHOW) -> str:
    """Hide anything that looks like a secret or an email in a string we are about to show."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if len(text) > limit:
        text = text[:limit] + "…"
    text = SECRET_SHAPE.sub(MASK, text)
    text = DSN.sub(lambda m: m.group(0).replace(":" + m.group(1) + "@", ":" + MASK + "@"), text)
    text = BEARER.sub(lambda m: m.group(1) + " " + MASK, text)
    text = KV.sub(lambda m: m.group(1) + MASK, text)
    text = USERINFO.sub(r"\1" + MASK + "@", text)
    text = EMAIL.sub(lambda m: m.group(1) + MASK + "@" + m.group(2), text)  # screenshots get shared
    text = TOKENISH.sub(lambda m: MASK if random_looking(m.group(0)) else m.group(0), text)
    return text
