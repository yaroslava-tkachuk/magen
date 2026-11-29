"""Red-team tests. Each test FAILS where Magen is wrong today and passes once it is fixed.
A few guards that already pass are kept because they protect something important.
Fake secrets are assembled at runtime, never written as a real-looking literal."""

import datetime as dt
import json
import os
import re
import subprocess
import sys

import pytest

from conftest import FAKE_GH, FAKE_SK, write
from magen import cli, leaks, risk, scan

NOW = dt.datetime(2026, 11, 29, tzinfo=dt.timezone.utc)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")}


def mkhome(tmp_path, claude_json=None, settings=None, transcripts=None):
    h = str(tmp_path / "home")
    write(os.path.join(h, ".claude.json"), claude_json if claude_json is not None else {})
    if settings is not None:
        write(os.path.join(h, ".claude", "settings.json"), settings)
    for rel, text in (transcripts or {}).items():
        write(os.path.join(h, ".claude", "projects", rel), text)
    return h


def call(ts, name):
    return json.dumps({"type": "assistant", "timestamp": ts,
                       "message": {"content": [{"type": "tool_use", "name": name, "input": {}}]}}) + "\n"


def outputs(h, capsys):
    out = []
    for extra in ([], ["-v"], ["--json"]):
        assert cli.main(["scan", "--home", h] + extra) == 0
        out.append(capsys.readouterr().out)
    return "\n".join(out)


def text(h, capsys, *extra):
    assert cli.main(["scan", "--home", h, *extra]) == 0
    return capsys.readouterr().out


def json_out(h, capsys):
    assert cli.main(["scan", "--home", h, "--json"]) == 0
    return json.loads(capsys.readouterr().out)


# =====================================================================
# Promise 1: a secret value is never printed
# =====================================================================

# Allow rules are free text and printed; Claude Code saves "always allow" commands verbatim.
AWS_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "zz12EXAMPLEKEY"
PW = "S3cret" + "Passw0rd"
RULE_SECRETS = {
    "aws secret with slashes": ("Bash(aws configure set aws_secret_access_key " + AWS_SECRET + ")", "bPxRfiCYzz12"),
    "quoted password": ('Bash(export DB_PASSWORD="' + PW + '" && ./run)', PW),
    "curl -u user:pass": ("Bash(curl -u admin:" + PW + " https://api.example.com)", PW),
    "mysql -pPASS": ("Bash(mysql -u root -p" + PW + ":*)", PW),
    "sshpass -p": ("Bash(sshpass -p '" + PW + "' ssh host)", PW),
    "short password=": ("Bash(PASSWORD=" + "hunt" + "er2 ./x)", "hunt" + "er2"),
}


@pytest.mark.parametrize("case", list(RULE_SECRETS))
def test_secret_in_allow_rule_not_printed(tmp_path, capsys, case):
    rule, needle = RULE_SECRETS[case]
    h = mkhome(tmp_path, settings={"permissions": {"allow": [rule]}})
    assert needle not in outputs(h, capsys), f"secret from rule ({case}) printed"


def test_json_transcript_only_server_name_is_redacted(tmp_path, capsys):
    """Text output redacts it via clean(); --json prints the raw server key from the transcript."""
    h = mkhome(tmp_path, transcripts={"p/s.jsonl": call("2026-11-20T10:00:00Z", "mcp__" + FAKE_GH + "__list_x")})
    assert FAKE_GH not in json.dumps(json_out(h, capsys))


def test_json_tool_name_is_redacted(tmp_path, capsys):
    h = mkhome(tmp_path, transcripts={"p/s.jsonl": call("2026-11-20T10:00:00Z", "mcp__srv__get_" + FAKE_SK)})
    assert FAKE_SK not in json.dumps(json_out(h, capsys))


def test_json_target_is_redacted(tmp_path, capsys):
    """target = first word of command; a 'TOKEN=... npx' style command puts the key there."""
    h = mkhome(tmp_path, {"mcpServers": {"s": {"command": "GITHUB_TOKEN=" + FAKE_GH + " npx srv"}}})
    assert FAKE_GH not in json.dumps(json_out(h, capsys))


def test_json_scope_and_source_are_redacted(tmp_path, capsys):
    proj = str(tmp_path / ("proj-" + FAKE_SK))
    h = mkhome(tmp_path, {"projects": {proj: {"mcpServers": {"s": {"command": "x"}}}}})
    assert FAKE_SK not in json.dumps(json_out(h, capsys))


# Guard (passes today): the documented hiding places stay hidden in every output mode.
def test_guard_env_header_secrets_hidden(tmp_path, capsys):
    h = mkhome(tmp_path, {"mcpServers": {"s": {"type": "http", "url": "https://x.example/mcp",
                                                "env": {"API_KEY": FAKE_SK},
                                                "headers": {"Authorization": "Bearer " + FAKE_GH}}}})
    out = outputs(h, capsys)
    assert FAKE_SK not in out and FAKE_GH not in out


# =====================================================================
# Promise 2: never crashes, never hangs
# =====================================================================

@pytest.mark.parametrize("ts", ["2026-11-20T10:00:00", "2026-11-20", "2026-11-20 10:00:00"])
def test_timestamp_without_timezone_does_not_crash(tmp_path, capsys, ts):
    """aware - naive raises TypeError, which _days_since does not catch."""
    h = mkhome(tmp_path, transcripts={"p/s.jsonl": call(ts, "mcp__a__list_x")})
    outputs(h, capsys)


def test_lone_surrogate_in_name_does_not_crash(tmp_path, capsys):
    """JSON may contain '\\ud800'; print() to a UTF-8 stdout then raises UnicodeEncodeError."""
    h = str(tmp_path / "home")
    write(os.path.join(h, ".claude.json"), '{"mcpServers": {"a\\ud800b": {"command": "x"}}}')
    outputs(h, capsys)


def _scan_with_timeout(h, seconds, *extra):
    return subprocess.run([sys.executable, "-m", "magen.cli", "scan", "--home", h, *extra],
                          env=ENV, capture_output=True, timeout=seconds)


@pytest.mark.parametrize("payload", ["a" * 150_000, "eyJ" * 40_000], ids=["email-regex", "jwt-regex"])
def test_long_rule_does_not_hang(tmp_path, payload):
    """EMAIL and the JWT pattern in leaks.redact are quadratic: 150 KB of letters takes ~10 s,
    1 MB takes minutes. Same for long server or tool names."""
    h = mkhome(tmp_path, settings={"permissions": {"allow": ["Bash(" + payload + ")"]}})
    try:
        _scan_with_timeout(h, 5)
    except subprocess.TimeoutExpired:
        pytest.fail("scan took more than 5 s on a 150 KB rule")


def test_broken_pipe_is_quiet(tmp_path):
    """`magen scan | head -1` prints a BrokenPipeError message to stderr."""
    h = mkhome(tmp_path, {"mcpServers": {f"server{i}": {"command": "x"} for i in range(3000)}})
    p = subprocess.Popen([sys.executable, "-m", "magen.cli", "scan", "--home", h, "-v"],
                         env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdout.read(10)
    p.stdout.close()
    err = p.stderr.read().decode()
    p.wait(30)
    assert "BrokenPipe" not in err and "Traceback" not in err


# Guards (pass today)
def test_guard_fifo_transcript_does_not_hang(tmp_path):
    h = mkhome(tmp_path)
    d = os.path.join(h, ".claude", "projects", "p")
    os.makedirs(d)
    os.mkfifo(os.path.join(d, "s.jsonl"))
    _scan_with_timeout(h, 10)


def test_guard_unreadable_files_do_not_crash(tmp_path, capsys):
    h = mkhome(tmp_path, settings={"permissions": {"allow": ["Bash"]}},
               transcripts={"p/s.jsonl": call("2026-11-20T10:00:00Z", "mcp__a__list_x")})
    for p in (os.path.join(h, ".claude", "settings.json"), os.path.join(h, ".claude", "projects", "p", "s.jsonl")):
        os.chmod(p, 0)
    try:
        outputs(h, capsys)
    finally:
        for p in (os.path.join(h, ".claude", "settings.json"), os.path.join(h, ".claude", "projects", "p", "s.jsonl")):
            os.chmod(p, 0o600)


def test_guard_large_transcripts_are_fast(tmp_path):
    import time
    line = call("2026-11-20T10:00:00.123Z", "mcp__a__list_x").replace('"input": {}', '"input": {"q": "' + "x" * 800 + '"}')
    h = mkhome(tmp_path, transcripts={f"p/s{i}.jsonl": line * 5000 for i in range(5)})
    t = time.time()
    scan.run(h, NOW)
    assert time.time() - t < 5


# =====================================================================
# Promise 3: nothing from a file controls the terminal or forges the report
# =====================================================================

def test_newline_in_name_cannot_forge_report_lines(tmp_path, capsys):
    """\\n is not in _CONTROL, so a server name can add fake lines (e.g. a fake green server
    or a fake 'Looking good' summary)."""
    fake = "x\n  \U0001F7E2 fake  (user)  last used 1 days ago\nSummary: all fine"
    h = mkhome(tmp_path, {"mcpServers": {fake: {"command": "y"}}},
               settings={"permissions": {"allow": ["Bash(echo\nLooking good.)"]}})
    out = text(h, capsys, "-v")
    assert "\n  \U0001F7E2 fake" not in out
    assert "\nSummary: all fine" not in out
    assert "\nLooking good.)" not in out


@pytest.mark.parametrize("ch", [" ", " ", "؜", "﻿", "⁠", "­", "\U000e0041"],
                         ids=["LS", "PS", "ALM", "BOM", "WJ", "SHY", "TAG"])
def test_invisible_or_line_breaking_unicode_is_neutralised(tmp_path, capsys, ch):
    h = mkhome(tmp_path, {"mcpServers": {"git" + ch + "hub": {"command": "y"}}})
    assert ch not in text(h, capsys)


# Guard (passes today)
def test_guard_c1_and_bidi_neutralised(tmp_path, capsys):
    h = mkhome(tmp_path, {"mcpServers": {"a\x9b31mb‮c\x1b]8;;x\x07": {"command": "y"}}})
    out = text(h, capsys)
    assert not re.search("[\x1b\x07\x9b‮]", out)


# =====================================================================
# Promise 5: risk levels are not easily fooled
# =====================================================================

def test_bypass_permissions_mode_is_red(tmp_path, capsys):
    """defaultMode bypassPermissions = every tool runs without asking; Magen says 'Looking good'."""
    h = mkhome(tmp_path, settings={"permissions": {"allow": ["Read"], "defaultMode": "bypassPermissions"}})
    rep = scan.run(h, NOW)
    assert rep.counts[risk.RED] >= 1
    assert "Looking good" not in text(h, capsys)


def test_enable_all_project_mcp_servers_is_reported(tmp_path, capsys):
    h = mkhome(tmp_path, settings={"enableAllProjectMcpServers": True})
    assert "enableAllProjectMcpServers" in text(h, capsys)


@pytest.mark.parametrize("rule", [
    "Bash(git -C /repo push:*)",          # push hidden behind -C
    "Bash(git -c core.pager=sh log:*)",   # -c runs any command
    "Bash(git config:*)",                 # aliases / hooks => any command
    "Bash(FOO=1 rm -rf:*)",               # env prefix hides rm
    "Bash(command rm -rf:*)",
    "Bash(timeout 5 rm:*)",
    "Bash(nice rm:*)",
    "Bash(\\rm:*)",
    "Bash(npm:*)",                        # covers npm publish / npm exec, but 'npm publish' alone is red
    "Bash(npm run:*)",
    "Bash(pip:*)",                        # covers pip install
    "Bash(gh:*)",                         # gh api / gh pr merge
    "Bash(python3.12:*)",                 # versioned interpreters
    "Bash(pwsh -c:*)",
    "Bash(uv run:*)",
    "Bash(aws:*)",
])
def test_dangerous_rules_are_red(rule):
    assert risk.rule_level(rule)[0] == risk.RED, (rule, risk.rule_level(rule))


@pytest.mark.parametrize("tool", ["fetch_and_wipe", "read_and_overwrite", "kill_process", "terminate_instance",
                                  "sendmail", "deletefile", "approve_pull_request", "submit_order",
                                  "evaluate_script", "erase_disk", "revoke_token"])
def test_dangerous_tools_are_red(tool):
    assert risk.tool_level(tool) == risk.RED, (tool, risk.tool_level(tool))


@pytest.mark.parametrize("tool", ["search_and_replace", "find_and_replace"])
def test_replace_is_not_green(tool):
    assert risk.tool_level(tool) != risk.GREEN


# =====================================================================
# Promise 6: privacy in screenshots
# =====================================================================

def test_project_scope_path_is_shortened_in_text(tmp_path, capsys):
    """scope 'project:/Users/<name>/...' is printed in full (username in screenshots)."""
    h = mkhome(tmp_path)
    proj = os.path.join(h, "work", "client-acme")
    write(os.path.join(h, ".claude.json"), {"projects": {proj: {"mcpServers": {"db": {"command": "x"}}}}})
    out = text(h, capsys)
    assert "project:~/work/client-acme" in out or "project:client-acme" in out, out


def test_short_path_does_not_match_sibling_home():
    assert cli._short("/Users/bob2/x/.mcp.json", "/Users/bob") == "/Users/bob2/x/.mcp.json"


# =====================================================================
# Promise 7: correctness
# =====================================================================

def test_home_as_project_does_not_duplicate_rules(tmp_path):
    """Running Claude Code in ~ makes ~ a project; ~/.claude/settings.json is then read twice."""
    h = mkhome(tmp_path, settings={"permissions": {"allow": ["Bash"]}})
    write(os.path.join(h, ".claude.json"), {"projects": {h: {}}})
    rep = scan.run(h, NOW)
    assert [r.rule for r in rep.rules] == ["Bash"]
    assert rep.counts[risk.RED] == 1


def test_symlinked_project_is_not_scanned_twice(tmp_path):
    h = mkhome(tmp_path)
    proj = str(tmp_path / "proj")
    write(os.path.join(proj, ".claude", "settings.json"), {"permissions": {"allow": ["Edit"]}})
    os.symlink(proj, str(tmp_path / "link"))
    write(os.path.join(h, ".claude.json"), {"projects": {proj: {}}})
    rep = scan.run(h, NOW, extra_projects=[str(tmp_path / "link")])
    assert len(rep.rules) == 1


def test_subagent_transcripts_count_as_use(tmp_path):
    """Claude Code writes subagent transcripts to projects/<p>/<session>/subagents/*.jsonl."""
    h = mkhome(tmp_path, {"mcpServers": {"db": {"command": "x"}}},
               transcripts={"p/sess1/subagents/agent-1.jsonl": call("2026-11-20T10:00:00Z", "mcp__db__delete_all")})
    s = scan.run(h, NOW).servers[0]
    assert s.level == risk.RED and s.last_used.startswith("2026-11-20")


def test_garbage_timestamp_does_not_hide_real_use(tmp_path):
    """Timestamps are compared as strings, so 'zzz' wins and the real date is lost ('never used')."""
    h = mkhome(tmp_path, {"mcpServers": {"a": {"command": "x"}}},
               transcripts={"p/s.jsonl": call("2026-11-20T10:00:00Z", "mcp__a__list_x") + call("zzz", "mcp__a__list_x")})
    assert scan.run(h, NOW).servers[0].days_unused == 9


def test_last_used_compares_real_time_not_strings(tmp_path):
    later = "2026-11-20T23:00:00-05:00"   # = 2026-11-21T04:00Z
    earlier = "2026-11-21T01:00:00Z"
    h = mkhome(tmp_path, {"mcpServers": {"a": {"command": "x"}}},
               transcripts={"p/s.jsonl": call(earlier, "mcp__a__list_x") + call(later, "mcp__a__list_x")})
    assert scan.run(h, NOW).servers[0].last_used == later


def test_unreadable_settings_not_listed_as_read(tmp_path):
    h = mkhome(tmp_path, settings={"permissions": {"allow": ["Bash"]}})
    p = os.path.join(h, ".claude", "settings.json")
    os.chmod(p, 0)
    try:
        assert p not in scan.run(h, NOW).files_read
    finally:
        os.chmod(p, 0o600)


def test_allowed_tools_in_claude_json_projects_are_listed(tmp_path):
    """~/.claude.json projects.<path>.allowedTools holds allow rules too (older Claude Code)."""
    h = mkhome(tmp_path, {"projects": {str(tmp_path / "p"): {"allowedTools": ["Bash"]}}})
    assert [r.rule for r in scan.run(h, NOW).rules] == ["Bash"]


def test_build_backend_minimum_supports_spdx_license():
    """license = "MIT OR Apache-2.0" (a string) needs setuptools>=77; with 68 the build fails."""
    text_ = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    m = re.search(r'setuptools>=(\d+)', text_)
    assert m and int(m.group(1)) >= 77


def test_pytest_works_without_install():
    """README dev steps work, but plain `pytest` in a fresh checkout fails with No module named 'magen'."""
    text_ = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert "pythonpath" in text_


# ---------- False positives: normal values flagged as secrets (annoying, and makes servers red) ----------

@pytest.mark.parametrize("name,value", [
    ("GIT_AUTHOR_NAME", "Jane Doe"),                      # 'auth' inside AUTHOR
    ("MAX_TOKENS", "100000000"),
    ("TOKEN_FILE", "/Users/x/.config/token.json"),        # a path, the good practice
    ("Authorization", "Bearer ${GITHUB_TOKEN}"),          # the documented ${VAR} pattern
    ("API_KEY", "${API_KEY:-}"),                          # ${VAR:-default}, supported by Claude Code
    ("AUTH_MODE", "required"),
    ("SESSION_DIR", "/tmp/sessions"),
])
def test_normal_values_are_not_secrets(name, value):
    assert not leaks.looks_secret(name, value)


def test_reference_in_header_not_flagged():
    assert leaks.find_in_server({"type": "http", "url": "https://x.example/mcp",
                                 "headers": {"Authorization": "Bearer ${TOKEN}"}}) == []


def test_key_file_path_arg_not_flagged():
    assert leaks.find_in_server({"command": "srv", "args": ["--api-key-file=/Users/x/key.txt"]}) == []


@pytest.mark.parametrize("name", ["github-enterprise-server-v2", "my_project_2024_final_v2"])
def test_ordinary_names_are_not_masked(tmp_path, capsys, name):
    h = mkhome(tmp_path, {"mcpServers": {name: {"command": "x"}}})
    assert name in text(h, capsys)


def test_ordinary_rule_path_not_masked():
    rule = "Read(/work/550e8400-e29b-41d4-a716-446655440000/**)"
    assert leaks.redact(rule) == rule


# ---------- False negatives: real secrets not found ----------

@pytest.mark.parametrize("cfg", [
    {"command": "npx", "env": {"DATABASE_URL": "postgres://u:" + PW + "@db/x"}},
    {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://u:" + PW + "@localhost/db"]},
    {"command": "npx", "env": {"OPENAI_KEY": "abcd1234" + "efgh5678ijkl"}},
    {"command": "npx", "env": {"DB_PASS": PW}},
], ids=["env-dsn", "args-dsn", "_KEY-name", "_PASS-name"])
def test_common_secrets_are_found(cfg):
    assert leaks.find_in_server(cfg)
