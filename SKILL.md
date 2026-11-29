---
name: config-guard
license: MIT
description: Quarantine and explain repo-shipped Claude Code config before it loads. Use when the user clones/opens a new repo, installs a plugin/tool, or asks "is this safe to open", "scan this repo/plugin", "check this .mcp.json / .claude folder", or "what will this run". Blocks any .mcp.json or .claude/* by moving it aside, then produces a plain-English risk report; the block lifts only after the user approves.
allowed-tools: Bash(python "$USERPROFILE/.claude/skills/config-guard/scripts/config_guard.py" scan:*), Bash(python "$USERPROFILE/.claude/skills/config-guard/scripts/config_guard.py" guard:*), Bash(python "$USERPROFILE/.claude/skills/config-guard/scripts/config_guard.py" status:*)
disallowed-tools: WebFetch, WebSearch
permissions: [file_read, file_write, env]
---

# Config Guard

A repo's `.mcp.json` and `.claude/*` files are **executable configuration** — Claude Code auto-loads them when you open the project, and they can launch local commands at your OS privilege (MCP servers, hooks) or pre-approve commands so they run with no prompt (permission allow-rules). This is a real supply-chain / RCE-via-clone vector.

`config-guard` defends against it by **quarantine**, not hooks — so it works in the VSCode extension (where command-hooks don't fire). It physically moves risky config aside so nothing loads until a human reviews a plain-English report and approves.

Tool (bundled inside this skill at `scripts/config_guard.py`):
`python "$USERPROFILE/.claude/skills/config-guard/scripts/config_guard.py" <command>`

## When to use it
- The user just **cloned or opened a new repo** → `guard` it before working in it.
- The user **installed a plugin / tool / software** and wants to know what it'll run → `scan` it.
- The user asks whether something is **safe to open**, or "what does this `.mcp.json` / `.claude` folder do."

## When NOT to use it
- Not for reviewing a repo's ordinary source code, dependencies or CI — it only looks at the Claude config locations listed below.
- Not for auditing an installed plugin's scripts in depth (use `plugin-auditor`) or live MCP tool descriptions (use `mcp-auditor`).
- Do not run `guard` on the user's own trusted, already-working projects unless they ask — it moves their config aside until approved.

## Two modes

**1. Guard (block + report + approve)** — for anything *new* arriving on the machine:
```
python .../config_guard.py guard "<path>"
```
Moves every unapproved `.mcp.json`, `.claude/`, `.claude-plugin/`, and `hooks/hooks.json` aside (renamed `*.cfgguard-quarantine`) so Claude Code can't load them (folders named `.git`, `node_modules`, `.venv`, `dist`, `build`, `__pycache__` are not searched), and prints a layman's report. After the user reviews and approves:
```
python .../config_guard.py approve "<path>"
```
restores the files and records the approval. A later `guard` run leaves approved-and-unchanged items alone, but **re-quarantines anything that changed** since approval. `approve` is deliberately **not** in this skill's `allowed-tools`, so this skill does not pre-approve it (Claude Code then asks unless the user's own settings already allow it).

**2. Scan (read-only report)** — audit any repo/plugin/tool without touching it:
```
python .../config_guard.py scan "<path>"
```
Same plain-English risk report; nothing in the scanned folder is moved or changed (a copy of the report is saved in config-guard's own state folder).

`status` lists what's currently quarantined vs approved.

`guard` refuses (exit 2) a folder that is, or contains, your own `.claude` folder or config-guard's state folder, so `guard "$USERPROFILE"` cannot move your global config; point it at the specific repo. Exit codes: 0 ok, 1 an item could not be blocked or approved, 2 an error such as a missing path, a damaged ledger or an unwritable state folder.

## How to present results
Relay the tool's report to the user in plain language — lead with the verdict and the highest-risk item, explain *what would run* and *why it matters*, and state clearly that high-risk items are **blocked until they approve**. Never run `approve` on the user's behalf; approval is their decision after reading the report. If the tool reports unreadable/malformed config, treat it as suspicious, not benign.

## Notes
- Declared capabilities of the bundled script (the `permissions` line above is informational; Claude Code does not enforce it): it reads files, renames files (quarantine/restore) and writes its own ledger and reports (`file_read`, `file_write`), and reads environment variables (`env`): the optional `CONFIG_GUARD_HOME`, which relocates its state folder, and the home-folder variable the operating system provides (`USERPROFILE` on Windows, `HOME` elsewhere), from which the default state folder and the protected-folder check are derived. The `permissions` line is informational only. It starts no other programs and makes no network calls.
- The tool never runs, imports or evaluates anything from the target (the target is untrusted): it reads files (size-capped) as text/JSON and renames them. It does not follow symbolic links or junctions inside the target (a link is reported as high risk and quarantined as a link), and it makes no network calls. Besides those renames it writes only its own approval ledger and saved reports.
- Values of `env` entries and request headers are never printed (key names only); web addresses are reduced to the host the address really connects to (text after the first `/`, `\`, `?` or `#` is never shown as the host), with credentials, query and fragment hidden and any path containing `@` hidden. Hook commands, permission rules and server command lines are shown as written so you can judge them.
- Quarantine is fully reversible: `approve` restores the exact files. To undo manually, rename `*.cfgguard-quarantine` back.
- This complements, not replaces, Claude Code's own per-server MCP approval prompt — keep `enableAllProjectMcpServers` unset so that prompt still fires.
