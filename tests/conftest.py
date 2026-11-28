import json
import os

import pytest

# Fake keys are built at runtime, so no real-looking secret is ever written into the repo.
FAKE_GH = "gh" + "p_" + "A1b2C3d4" * 5
FAKE_SK = "sk-" + "test" + "Z9y8X7w6" * 3


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def call(ts, name):
    return json.dumps({"type": "assistant", "timestamp": ts,
                       "message": {"content": [{"type": "tool_use", "name": name, "input": {}}]}}) + "\n"


@pytest.fixture
def home(tmp_path):
    h = str(tmp_path / "home")
    proj = str(tmp_path / "proj")
    write(os.path.join(h, ".claude.json"), {
        "mcpServers": {
            "github": {"command": "npx", "args": ["-y", "server-github"], "env": {"GITHUB_TOKEN": FAKE_GH}},
            "notes": {"command": "notes-mcp", "env": {"NOTES_TOKEN": "${NOTES_TOKEN}"}},
        },
        "projects": {proj: {"mcpServers": {"db": {"type": "http", "url": "https://db.example/mcp?api_key=" + FAKE_SK}}}},
    })
    write(os.path.join(h, ".claude", "settings.json"),
          {"permissions": {"allow": ["Bash", "Read", "mcp__github", "Bash(git status:*)", "Bash(rm -rf:*)"],
                           "deny": ["WebFetch"]}})
    write(os.path.join(proj, ".claude", "settings.local.json"),
          {"permissions": {"allow": ["mcp__claude_ai_Gmail__send_message", "Edit"]}})
    write(os.path.join(proj, ".mcp.json"),
          {"mcpServers": {"pass": {"command": "pw", "env": {"PASSWORD": "op://vault/item/password"}}}})
    write(os.path.join(h, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
          {"mcpServers": {"files": {"command": "files-mcp"}}})
    write(os.path.join(h, ".claude", "projects", "p1", "s1.jsonl"),
          call("2026-11-20T10:00:00Z", "mcp__github__list_issues")
          + call("2026-11-21T10:00:00Z", "mcp__github__create_pull_request")
          + call("2026-09-01T10:00:00Z", "mcp__notes__search_notes")
          + call("2026-11-25T10:00:00Z", "mcp__claude_ai_Gmail__search_threads")
          + call("2026-11-26T10:00:00Z", "mcp__claude_ai_Gmail__send_message")
          + "not json at all\n")
    return h
