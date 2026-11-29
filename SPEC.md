# Magen (מגן, "shield"): spec v0.1 (draft)

*Started 2026-11-29 by Yaroslava Tkachuk.*

## 1. Problem

AI agents get permissions faster than anyone can track them.
You connect a tool, click "yes, yes, yes, allow" without reading, and forget.
The access stays forever, gets broader than needed, and data spills from one connector into another.

The worst case is the **lethal trifecta**: one agent session with
1. access to **private data** (email, files, calendar),
2. exposure to **untrusted content** (web pages, incoming emails, documents from others),
3. a way to **send data out** (send email, web requests, posting).
Any prompt injection in (2) can then make the agent leak (1) through (3).

## 2. Who it's for

- **v1: individuals**, developers first, using Claude (Claude Code, Claude Desktop, claude.ai connectors).
- **Later: companies** (team policies, org dashboard). Not in v1.

## 3. Form

- **v1: a CLI** (`magen`), local only, nothing leaves the machine.
- **Later: a web app** "for mere mortals".

## 4. Principles

- **Local first.** No telemetry, no cloud, no account.
- **Never destroys.** Every change backs up the config first; "revoke" moves entries to a backup, never deletes.
- **Plain language.** Every permission explained as "this can SEND email as you", not as a scope string.
- **Quiet by default.** Only red-level things interrupt. Reminders are configurable (default: weekly).

## 5. Features

| # | Feature | What it does | Phase |
|---|---|---|---|
| 1 | Inventory | Lists every MCP server, connector and allow-rule Claude has | MVP |
| 2 | Explain | Translates each one into plain language: read / write / send / delete | MVP |
| 3 | Risk score | green read-only, yellow write, red send, delete, pay, run commands | MVP |
| 4 | Last used | From Claude's local transcripts: when each tool was last called; flags "unused for N days" | MVP |
| 6 | Digest | Weekly (configurable) summary: new grants, unused ones, red ones | MVP |
| 7 | Kill switch | `magen kill --red` disables all red-level servers at once (with backup, reversible) | MVP |
| 5 | Leases | Grant a server for 1 day / 1 week / until a date; it disables itself when the lease ends | v0.2 |
| 8 | Smart prompts | A Claude Code hook: green calls pass quietly, red calls stop with a clear plain-language question | v0.2 |
| 9 | Batch review | One calm review screen instead of 20 popups: keep / downgrade / lease / revoke | v0.2 |
| 10 | Trifecta alert | Detects when one session has private data + untrusted content + send-out, and warns or blocks | v0.3 |
| 11 | Activity log | Timeline of what the agent actually did with each permission | v0.3 |

## 6. Where the data is (Claude, macOS; checked on a real Mac)

| Source | Path | What's there |
|---|---|---|
| Claude Code, user | `~/.claude.json` → `mcpServers`, and `projects.<path>.mcpServers` | MCP servers (global + per project) |
| Claude Code, settings | `~/.claude/settings.json`, `<project>/.claude/settings.json`, `settings.local.json` | `permissions.allow / ask / deny` rules |
| Project MCP | `<project>/.mcp.json` | MCP servers shared in a repo |
| Claude Code transcripts | `~/.claude/projects/*/*.jsonl` | Every tool call (`mcp__<server>__<tool>`) with time → "last used", activity log |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` | Desktop MCP servers |
| claude.ai connectors | remote (Gmail, Docs, …) | **Open question:** not listed locally; v1 shows them from tool names seen in transcripts and links to the settings page |

## 6b. Where Magen keeps its own data

- **Magen stores no secrets.** It reads configs and transcripts in place; tokens stay where the tools keep them.
- **Its own state** (leases, backups of disabled entries, digest history, settings) is not secret:
  plain local files in `~/.magen/` (JSON, or SQLite later), folder permission `700`, files `600`.
- **If a secret is ever needed** (v2+, e.g. a token to revoke at a provider): the **OS keychain**
  (macOS Keychain, Windows Credential Manager, Linux Secret Service) through one interface, e.g. Python `keyring`.
  Optional adapters later: 1Password CLI (`op`), Bitwarden.
- **Feature #12 (MVP): plaintext secret finder.** MCP configs often hold API keys in plain text (`env: {API_KEY: ...}`).
  `magen scan` flags them red and suggests moving them to the keychain. Values are never printed, only "found a key in X".

## 6c. Ideas for v0.2 (from questions on launch night)

- **Last-seen notebook.** Claude Code deletes history after `cleanupPeriodDays` (default 30). Each scan, Magen
  writes the last use of every tool to `~/.magen/last_seen.json` (no secrets, names and dates only), so its memory
  grows past Claude's window: "last used 74 days ago" instead of "not used in the last 30 days".
  First feature that writes; it writes only inside `~/.magen/`, and the no-writes test becomes "writes only there".
- **Know a server's tools without running it.** Check whether Claude keeps a local cache of each MCP server's
  tool list; if it does, read it, so `[?]` becomes a real level. Unknown yet, to be checked, not assumed.
- **Opt-in `magen scan --probe`.** Starts servers on purpose to list their tools, only when asked, with a clear warning.
  Never the default: the default promise stays "runs nothing, no network".

## 7. CLI (MVP)

```
magen scan              # inventory: everything, grouped by source, with risk colour
magen explain <name>    # plain-language: what this server/rule can do
magen unused [--days 30]# not used in N days
magen digest            # the weekly summary (also: magen digest --schedule weekly)
magen kill --red        # disable all red (backup first; `magen restore` undoes)
magen restore           # bring back what kill/revoke disabled
```

v0.2: `magen lease <name> --for 7d`, `magen review`, `magen guard install` (the hook).
v0.3: `magen trifecta`, `magen log`.

## 8. Risk rules (first version)

- **red**: send/post/publish, delete/trash, payments, shell (`Bash(*)` allow-rules), write to external services, broad wildcards (`mcp__*`).
- **yellow**: create/update/edit, write local files.
- **green**: read/list/get/search.
- Rules come from tool names and descriptions first; a small hand-made table for known connectors (Gmail, google Drive, GitHub, Slack, …).

## 9. Out of scope for v1

Other AI tools (ChatGPT, Cursor, …), companies/teams, the web app, revoking OAuth at the provider (v1 links to the provider's page instead).

## 10. Decisions (2026-11-29)

- **Name: Magen** (Hebrew מגן, "shield"). To do: check the name is free on GitHub and PyPI.
- **Language: Python.** MVP with what we know well; Rust maybe later.
- **Open source from day 1.** Why it's safe:
  - Where Claude keeps its configs is already public documentation; Magen reveals nothing new.
  - Security through secrecy doesn't work (Kerckhoffs's principle). Trusted security tools are open: Signal, OpenSSL, gitleaks, trufflehog.
  - For a tool that reads your configs, open source is a *feature*: anyone can check it sends nothing anywhere.
  - The real risk is the **supply chain** (someone poisons a release). So: no network access in the code, very few dependencies,
    pinned versions, signed releases / PyPI trusted publishing, 2FA on GitHub and PyPI.

## 10b. Still open

1. Can claude.ai connector grants be listed from the machine, or only seen through use?
2. Smart prompts: build on Claude Code hooks (`PreToolUse`), check what they allow.
3. License (MIT or Apache-2.0).

## 11. Medium

Part 1 idea: "The lethal trifecta: why your AI agent's permissions are a bigger risk than you think", with `magen scan` on a real machine as the demo.
