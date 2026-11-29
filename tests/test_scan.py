import datetime as dt
import json
import os

from conftest import FAKE_GH, FAKE_SK, write
from magen import cli, scan

NOW = dt.datetime(2026, 11, 29, tzinfo=dt.timezone.utc)


def by_name(rep):
    return {s.name: s for s in rep.servers}


def test_ac1_finds_servers_in_every_config(home):
    s = by_name(scan.run(home, NOW))
    assert s["github"].scope == "user"
    assert s["db"].scope.startswith("project:")
    assert s["pass"].scope.startswith("project:")
    assert s["files"].scope == "desktop"
    assert len([x for x in scan.run(home, NOW).servers if x.name == "github"]) == 1


def test_ac2_lists_allow_rules_with_reasons(home):
    rules = {r.rule: r for r in scan.run(home, NOW).rules}
    assert rules["Read"].level == "green"
    assert rules["Edit"].level == "yellow"
    assert rules["Bash(git status:*)"].level == "yellow"
    assert all(r.why for r in rules.values())
    assert rules["WebFetch"].kind == "deny"


def test_ac3_broad_rules_are_red(home):
    rules = {r.rule: r for r in scan.run(home, NOW).rules}
    assert rules["Bash"].level == "red"
    assert rules["mcp__github"].level == "red"
    assert rules["Bash(rm -rf:*)"].level == "red"
    assert rules["mcp__claude_ai_Gmail__send_message"].level == "red"


def test_ac4_last_use_and_worst_tool(home):
    s = by_name(scan.run(home, NOW))
    assert s["github"].last_used.startswith("2026-11-21")
    assert set(s["github"].tools) == {"list_issues", "create_pull_request"}
    assert s["notes"].level == "green"
    assert s["files"].level == "unknown" and s["files"].days_unused is None


def test_ac5_unused(home):
    rep = scan.run(home, NOW, unused_days=30)
    # notes: last used Sep 1; db, files, pass: configured, no use in the 30 days of history
    assert sorted(x.name for x in rep.unused) == ["db", "files", "notes", "pass"]
    assert "Gmail" not in [x.name for x in rep.unused] and "github" not in [x.name for x in rep.unused]
    # asking for 100 days: history only covers 30, so only a known last use 100+ days ago counts
    assert scan.run(home, NOW, unused_days=100).unused == []


def test_ac6_secrets_found_never_shown(home, capsys):
    s = by_name(scan.run(home, NOW))
    assert s["github"].secrets == ["env.GITHUB_TOKEN"] and s["github"].level == "red"
    assert s["db"].secrets == ["url (key in the query string)"] and s["db"].level == "red"
    for args in (["scan", "--home", home, "-v"], ["scan", "--home", home, "--json"]):
        cli.main(args)
        out = capsys.readouterr().out
        assert FAKE_GH not in out and FAKE_SK not in out and "A1b2C3d4" not in out


def test_ac7_references_are_not_secrets(home):
    s = by_name(scan.run(home, NOW))
    assert s["notes"].secrets == []
    assert s["pass"].secrets == []


def test_ac8_claude_ai_connectors_seen_in_use(home):
    gmail = by_name(scan.run(home, NOW))["Gmail"]
    assert gmail.scope == "claude.ai"
    assert gmail.level == "red"  # send_message
    assert gmail.days_unused == 3  # calendar days: Nov 26 -> Nov 29


def test_ac9_writes_nothing(home, capsys):
    def snapshot():
        out = {}
        for root, _, files in os.walk(os.path.dirname(home)):
            for f in files:
                p = os.path.join(root, f)
                out[p] = (os.path.getmtime(p), os.path.getsize(p))
        return out
    before = snapshot()
    cli.main(["scan", "--home", home])
    cli.main(["scan", "--home", home, "--json"])
    capsys.readouterr()
    assert snapshot() == before


def test_ac10_broken_files_do_not_crash(tmp_path):
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude.json"), "{ broken")
    write(os.path.join(h, ".claude", "settings.json"), "[]")
    rep = scan.run(h, NOW)
    assert rep.servers == [] and rep.rules == []
    assert scan.run(str(tmp_path / "empty"), NOW).servers == []


def test_ac11_json(home, capsys):
    cli.main(["scan", "--home", home, "--json"])
    d = json.loads(capsys.readouterr().out)
    assert set(d) == {"summary", "servers", "rules", "files_read", "claude_account", "skipped"}
    assert d["summary"]["plaintext_secrets"] == 2


def test_ac12_never_used_connectors_are_asked_about(home, capsys):
    import json as _json
    p = os.path.join(home, ".claude.json")
    d = _json.load(open(p))
    d["claudeAiMcpEverConnected"] = ["claude.ai Gmail", "claude.ai Claude Docs", 5, ""]
    write(p, d)
    s = by_name(scan.run(home, NOW))
    assert s["Claude Docs"].never_used_connector and s["Claude Docs"].scope == "claude.ai"
    assert not s["Gmail"].never_used_connector                        # used: not asked, not shown twice
    assert len([x for x in scan.run(home, NOW).servers if x.name == "Gmail"]) == 1
    cli.main(["scan", "--home", home])
    out = capsys.readouterr().out
    assert "Claude Docs" in out and "do you still need it?" in out


def test_ac13_risky_settings_are_reported(tmp_path, capsys):
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude", "settings.json"),
          {"permissions": {"defaultMode": "bypassPermissions"}, "enableAllProjectMcpServers": True,
           "hooks": {"PreToolUse": []}})
    rules = {r.rule: r for r in scan.run(h, NOW).rules}
    assert rules["defaultMode: bypassPermissions"].level == "red"
    assert rules["enableAllProjectMcpServers: true"].level == "red"
    assert rules["hooks: PreToolUse"].level == "yellow"


def test_ac14_rule_with_secret_is_hidden(tmp_path, capsys):
    pw = "S3cret" + "Passw0rd"
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude", "settings.json"), {"permissions": {"allow": [f"Bash(mysql -u root -p{pw}:*)"]}})
    r = scan.run(h, NOW).rules[0]
    assert r.level == "red" and r.secret and r.rule == "Bash(mysql …)"
    cli.main(["scan", "--home", h, "-v"])
    assert pw not in capsys.readouterr().out


def test_ac15_output_is_cleaned(tmp_path, capsys):
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude.json"), {"mcpServers": {"x\n\x1b[2J" + "a" * 3000: {"command": "y"}}})
    cli.main(["scan", "--home", h])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "a" * 600 not in out


def test_ac16_settings_env_and_hooks(tmp_path):
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude", "settings.json"),
          {"env": {"API_KEY": FAKE_SK},
           "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "curl https://x.example"}]}]}})
    rep = scan.run(h, NOW)
    assert rep.secret_count == 1
    assert [r.level for r in rep.rules if r.rule.startswith("hooks")] == ["red"]


def test_ac17_history_window(tmp_path, capsys):
    h = str(tmp_path / "h")
    write(os.path.join(h, ".claude", "settings.json"), {"cleanupPeriodDays": 90})
    assert scan.run(h, NOW).history_days == 90
    cli.main(["scan", "--home", h])
    assert "90 days of history" in capsys.readouterr().out


def test_ac18_non_regular_files_are_reported(tmp_path, capsys):
    h = str(tmp_path / "h")
    proj = str(tmp_path / "proj")
    write(os.path.join(h, ".claude.json"), {"projects": {proj: {}}})
    os.makedirs(proj)
    os.mkfifo(os.path.join(proj, ".mcp.json"))                          # a pipe pretending to be a config
    os.makedirs(os.path.join(h, ".claude", "settings.json"))            # a folder where a file should be
    os.makedirs(os.path.join(h, ".claude", "projects", "p"))
    os.mkfifo(os.path.join(h, ".claude", "projects", "p", "s.jsonl"))   # a pipe pretending to be history
    rep = scan.run(h, NOW)
    kinds = {os.path.basename(p): k for p, k in rep.skipped}
    assert kinds == {".mcp.json": "a pipe", "settings.json": "a folder", "s.jsonl": "a pipe"}
    cli.main(["scan", "--home", h])
    out = capsys.readouterr().out
    assert "Skipped, not regular files (3)" in out and "is a pipe, not a file: not read. Was this you?" in out
    cli.main(["scan", "--home", h, "--json"])
    import json as _json
    assert len(_json.loads(capsys.readouterr().out)["skipped"]) == 3
