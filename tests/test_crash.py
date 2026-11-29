"""Crash tests: try hard to make Magen crash, hang, leak a secret or lie."""

import ast
import datetime as dt
import json
import os
import pathlib
import threading

import pytest

from conftest import FAKE_GH, FAKE_SK, write
from magen import cli, leaks, risk, scan

NOW = dt.datetime(2026, 11, 29, tzinfo=dt.timezone.utc)
SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "magen"


def run_all(home, capsys):
    """scan + text + verbose + json; returns everything printed."""
    out = []
    for args in (["scan", "--home", home], ["scan", "--home", home, "-v"], ["scan", "--home", home, "--json"]):
        assert cli.main(args) == 0
        out.append(capsys.readouterr().out)
    return "\n".join(out)


def home_with(tmp_path, claude_json=None, settings=None, mcp=None, transcript=None):
    h = str(tmp_path / "h")
    proj = str(tmp_path / "p")
    cj = claude_json if claude_json is not None else {}
    if isinstance(cj, dict) and mcp is not None:
        cj = {**cj, "projects": {proj: {}}}
    write(os.path.join(h, ".claude.json"), cj)
    if settings is not None:
        write(os.path.join(h, ".claude", "settings.json"), settings)
    if mcp is not None:
        write(os.path.join(proj, ".mcp.json"), mcp)
    if transcript is not None:
        write(os.path.join(h, ".claude", "projects", "x", "t.jsonl"), transcript)
    return h


# ---------- 1. Secrets must never be printed, wherever they hide ----------

HIDING_PLACES = {
    "args after flag": {"command": "srv", "args": ["--token", FAKE_GH]},
    "args first": {"command": "srv", "args": [FAKE_GH, "x"]},
    "args flag=value": {"command": "srv", "args": ["--api-key=" + FAKE_SK]},
    "args header": {"command": "srv", "args": ["--header", "Authorization: Bearer " + FAKE_SK]},
    "command itself": {"command": "srv --token " + FAKE_GH},
    "url query": {"type": "http", "url": "https://x.example/mcp?token=" + FAKE_SK},
    "url userinfo": {"type": "http", "url": "https://me:" + FAKE_SK + "@x.example/mcp"},
    "url path": {"type": "sse", "url": "https://x.example/" + FAKE_GH + "/sse"},
    "env odd name": {"command": "srv", "env": {"GH": FAKE_GH}},
    "headers": {"type": "http", "url": "https://x.example", "headers": {"Authorization": "Bearer " + FAKE_SK}},
}


@pytest.mark.parametrize("place", list(HIDING_PLACES))
def test_secret_is_found_and_never_printed(tmp_path, capsys, place):
    h = home_with(tmp_path, {"mcpServers": {"srv": HIDING_PLACES[place]}})
    rep = scan.run(h, NOW)
    assert rep.servers[0].secrets, f"secret in {place} not found"
    assert rep.servers[0].level == risk.RED
    out = run_all(h, capsys)
    for s in (FAKE_GH, FAKE_SK, "A1b2C3d4", "Z9y8X7w6"):
        assert s not in out, f"secret from {place} leaked in output"


def test_secret_in_rule_is_not_printed(tmp_path, capsys):
    h = home_with(tmp_path, settings={"permissions": {"allow": [f"Bash(curl -H 'Authorization: Bearer {FAKE_SK}':*)"]}})
    assert FAKE_SK not in run_all(h, capsys)


# ---------- 2. Broken, hostile and weird inputs ----------

WEIRD = [
    [1, 2, 3],                                   # top level is a list
    {"mcpServers": [1, 2]},                       # servers is a list
    {"mcpServers": {"a": None, "b": 5, "c": "x"}},
    {"mcpServers": {"a": {"command": 5, "args": "not-a-list", "env": [1], "headers": "x", "url": 7}}},
    {"mcpServers": {"a": {"command": ["x"], "args": [None, 3, {"k": "v"}], "env": {"K": None, "T": 5}}}},
    {"projects": [1]},
    {"projects": {"": {}, "/nonexistent/\u0000bad": {"mcpServers": {}}}},
    {"mcpServers": {"": {"command": ""}}},
]


@pytest.mark.parametrize("data", WEIRD, ids=range(len(WEIRD)))
def test_weird_claude_json_does_not_crash(tmp_path, capsys, data):
    h = home_with(tmp_path, data)
    run_all(h, capsys)


@pytest.mark.parametrize("settings", [[1], {"permissions": [1]}, {"permissions": {"allow": "Bash"}},
                                      {"permissions": {"allow": [None, 5, "", "((((", "Bash(", "mcp__", "mcp____"]}}])
def test_weird_settings_do_not_crash(tmp_path, capsys, settings):
    h = home_with(tmp_path, settings=settings)
    run_all(h, capsys)


def test_weird_transcripts_do_not_crash(tmp_path, capsys):
    lines = [
        '{"type":"tool_use","timestamp":5,"message":{"content":[{"type":"tool_use","name":"mcp__a__b"}]}}',
        '{"type":"tool_use","timestamp":"2026-11-01T00:00:00Z","message":"str mcp__"}',
        '{"type":"tool_use","timestamp":"2026-11-01T00:00:00Z","message":{"content":[{"type":"tool_use","name":5}]}} mcp__',
        '{"type":"tool_use","timestamp":"not a date","message":{"content":[{"type":"tool_use","name":"mcp__a__c"}]}}',
        '{"type":"tool_use","timestamp":"2026-11-01T00:00:00Z","message":{"content":[{"type":"tool_use","name":"mcp__"}]}}',
        '[1, "tool_use", "mcp__x"]',
        '"tool_use" "mcp__ \xff\xfe garbage',
    ]
    h = home_with(tmp_path, transcript="\n".join(lines))
    run_all(h, capsys)


def test_deeply_nested_json_does_not_crash(tmp_path, capsys):
    h = home_with(tmp_path, "[" * 100000 + "]" * 100000)
    run_all(h, capsys)


def test_huge_transcript_line(tmp_path, capsys):
    big = json.dumps({"type": "assistant", "timestamp": "2026-11-01T00:00:00Z",
                      "message": {"content": [{"type": "tool_use", "name": "mcp__a__list_x", "input": {"x": "y" * 5_000_000}}]}})
    h = home_with(tmp_path, transcript=big)
    assert scan.run(h, NOW).servers[0].name == "a"


def test_fifo_config_does_not_hang(tmp_path, capsys):
    """A config that is a pipe would block open() forever."""
    h = home_with(tmp_path, {"projects": {str(tmp_path / "p"): {}}})
    os.makedirs(tmp_path / "p", exist_ok=True)
    os.mkfifo(tmp_path / "p" / ".mcp.json")
    t = threading.Thread(target=scan.run, args=(h, NOW), daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive(), "scan hung on a FIFO"


def test_directory_where_file_expected(tmp_path, capsys):
    h = str(tmp_path / "h")
    os.makedirs(os.path.join(h, ".claude.json"))
    os.makedirs(os.path.join(h, ".claude", "settings.json"))
    run_all(h, capsys)


def test_symlink_loop(tmp_path, capsys):
    h = home_with(tmp_path, {})
    os.makedirs(os.path.join(h, ".claude", "projects"), exist_ok=True)
    os.symlink(os.path.join(h, ".claude", "projects", "loop"), os.path.join(h, ".claude", "projects", "loop"))
    run_all(h, capsys)


# ---------- 3. Terminal tricks: names must not control your terminal ----------

def test_escape_sequences_are_neutralised(tmp_path, capsys):
    evil = "evil\x1b[2J\x1b]0;pwned\x07\r\x08name"
    h = home_with(tmp_path, {"mcpServers": {evil: {"command": "x\x1b[31m"}}},
                  settings={"permissions": {"allow": ["Bash(echo \x1b[2J:*)"]}},
                  transcript=json.dumps({"type": "assistant", "timestamp": "2026-11-01T00:00:00Z",
                                         "message": {"content": [{"type": "tool_use", "name": "mcp__z__send\x1b[2J"}]}}))
    cli.main(["scan", "--home", h, "-v"])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "\r" not in out and "\x08" not in out


# ---------- 4. Risk rules must not be fooled ----------

@pytest.mark.parametrize("rule", ["Bash", "Bash(*)", "Bash(:*)", "Bash(rm:*)", "Bash(/bin/rm -rf:*)",
                                  "Bash(bash -c:*)", "Bash(sh -c:*)", "Bash(python3 -c:*)", "Bash(node -e:*)",
                                  "Bash(xargs:*)", "Bash(env:*)", "Bash(sudo:*)", "Bash(curl:*)",
                                  "Bash(git push:*)", "Bash(npx:*)", "Bash(eval:*)", "Bash(find:*)",
                                  "mcp__github", "mcp__github__*", "Bash(  rm -rf /:*)"])
def test_dangerous_rules_are_red(rule):
    assert risk.rule_level(rule)[0] == risk.RED, rule


@pytest.mark.parametrize("rule", ["Bash(git status:*)", "Bash(ls:*)", "Read", "Read(./src/**)"])
def test_harmless_rules_are_not_red(rule):
    assert risk.rule_level(rule)[0] != risk.RED, rule


# ---------- 5. Hard promises ----------

NETWORK = {"dynamic import/exec", "socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib", "ssl", "subprocess", "asyncio"}


def test_no_network_or_subprocess_code():
    for f in SRC.glob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                if node.module == "urllib.parse":   # text parsing only, allowed
                    continue
                names = [node.module.split(".")[0]]
            elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("__import__", "exec", "eval"):
                names = ["dynamic import/exec"]
            assert not (set(names) & NETWORK), f"{f.name} imports {names}"


def test_no_writes_in_code():
    for f in SRC.glob("*.py"):
        text = f.read_text()
        for bad in ('"w"', "'w'", '"a"', "'a'", "os.remove", "os.unlink", "shutil", "rmtree", ".write("):
            assert bad not in text, f"{f.name} contains {bad}"


def test_no_dependencies():
    assert "dependencies = []" in (SRC.parent.parent / "pyproject.toml").read_text()


# ---------- 6. Privacy: emails never shown in full (found on a real Mac: org name = "<email>'s Organization") ----------

def test_account_email_masked_everywhere(tmp_path, capsys):
    h = home_with(tmp_path, {"oauthAccount": {"emailAddress": "someone.private@example.com",
                                              "organizationName": "someone.private@example.com's Organization"},
                             "mcpServers": {"x": {"command": "srv", "env": {"OWNER": "someone.private@example.com"}}}})
    out = run_all(h, capsys)
    assert "someone.private" not in out
    assert "s\u2022\u2022\u2022@example.com" in out or "s•••@example.com" in out


# ---------- 7. Nothing personal hides in the repo's images (phone photos carry GPS) ----------

def test_repo_images_have_no_metadata():
    import struct
    for img in (SRC.parent.parent / "docs").rglob("*"):
        if img.suffix.lower() in (".jpg", ".jpeg", ".heic", ".tif", ".tiff"):
            raise AssertionError(f"{img.name}: use PNG with metadata stripped")
        if img.suffix.lower() != ".png":
            continue
        b, i, chunks = img.read_bytes(), 8, set()
        while i < len(b):
            n, = struct.unpack(">I", b[i:i + 4])
            chunks.add(b[i + 4:i + 8].decode("latin1"))
            i += 12 + n
        assert not chunks & {"eXIf", "tEXt", "iTXt", "zTXt", "tIME"}, f"{img.name} has metadata: {chunks}"


# ---------- 8. Colors: only Magen's own labels, never text from files ----------

def test_colors_only_on_our_labels(tmp_path, capsys):
    evil = "  [red] fake"            # a name trying to look like a label
    h = home_with(tmp_path, {"mcpServers": {evil: {"command": "x"}, "ok": {"command": "y"}}},
                  settings={"permissions": {"allow": ["Bash", "Read"]}})
    cli.main(["scan", "--home", h, "--color", "always"])
    out = capsys.readouterr().out
    assert "\x1b[31m[red]\x1b[0m    Bash" in out
    assert "\x1b[32m[green]\x1b[0m  Read" in out
    import re as _re
    assert len(_re.findall("\x1b\\[", out)) == 2 * out.count("\x1b[0m")      # every color is closed
    for line in out.splitlines():                                              # the fake label stays plain
        if "fake" in line:
            assert line.count("\x1b[") == 2 and "\x1b[31m[red]\x1b[0m fake" not in line


def test_no_color_when_piped_or_asked(tmp_path, capsys, monkeypatch):
    h = home_with(tmp_path, settings={"permissions": {"allow": ["Bash"]}})
    cli.main(["scan", "--home", h])                       # capsys is not a terminal
    assert "\x1b" not in capsys.readouterr().out
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("FORCE_COLOR", "1")
    cli.main(["scan", "--home", h])
    assert "\x1b" not in capsys.readouterr().out
