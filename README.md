<p align="center">
  <img src="assets/banner.svg" width="900" alt="config-guard — untrusted repo config doesn't run until you approve it"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-e6a23c?style=flat-square&labelColor=0c1a28" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/dependencies-none%20(stdlib)-56c596?style=flat-square&labelColor=0c1a28" alt="No dependencies"/>
  <img src="https://img.shields.io/badge/surface-works%20in%20VS%20Code-46617b?style=flat-square&labelColor=0c1a28" alt="Works in the VS Code extension"/>
  <img src="https://img.shields.io/badge/default-blocks%20until%20approved-e6a23c?style=flat-square&labelColor=0c1a28" alt="Blocks until approved"/>
</p>

---

## What it is

When you open or clone a repo, Claude Code can **auto-load configuration it ships** — and that configuration can run programs on your computer:

- **`.mcp.json`** defines "MCP servers." Some connect to a website; others **run a program on your machine** the moment Claude loads, at your own user privilege.
- **`.claude/settings.json`** can define **hooks** (commands that run by themselves on events) and **permission allow-rules** (commands Claude runs with no permission prompt).
- **`.claude-plugin/`** and **`hooks/hooks.json`** can register the same auto-running hooks.

So a repo from the internet can run code just because you opened it. **config-guard** stops that by **quarantine** — it physically moves the config aside so nothing loads until you've read a plain-English report and approved it. It blocks by *moving files*, not by using Claude Code hooks, so it works in the VS Code extension too (where command-hooks don't fire).

---

## How it works

<p align="center">
  <img src="assets/lifecycle.svg" width="820" alt="guard blocks untrusted config, you review the report, approve unblocks what you trust"/>
</p>

`guard` moves risky config aside and writes a report. You read it. `approve` restores what you trust and remembers it by content fingerprint — so if a file **changes** later, the next `guard` run blocks it again. `scan` does the same report read-only, moving nothing.

---

## Install

config-guard is a self-contained Claude Code **skill** — Claude Code auto-discovers it, with **no configuration and no build step**. Clone it into your skills directory:

```bash
git clone https://github.com/ACME/config-guard.git ~/.claude/skills/config-guard
```

That's the whole install. The engine lives inside the skill at [`scripts/config_guard.py`](scripts/config_guard.py); the next time Claude Code runs, ask it to *"scan this repo"* or *"is this safe to open?"* and the skill activates.

### Requirements

| Tool | Needed for | If missing |
|------|-----------|------------|
| **Python 3.10+** — standard library only, no `pip install` | Everything | The tool can't run |

No third-party packages, no network calls, no services. The one external dependency is a Python interpreter on your `PATH`. (The test suite was run on Python 3.10, 3.12, 3.13 and 3.14; 3.11 was not run.)

---

## Usage

Run the four commands directly, or just ask Claude (the skill wraps them). Quote any path with spaces.

```bash
# look, don't touch — read-only report of any repo / plugin / tool
python scripts/config_guard.py scan    "C:/path/to/thing"

# block new/untrusted config until you review it
python scripts/config_guard.py guard   "C:/path/to/new-repo"

# after reviewing, unblock + remember the approval
python scripts/config_guard.py approve "C:/path/to/new-repo"

# see what's blocked vs approved
python scripts/config_guard.py status
```

**The typical flow for something new:** `guard` it → read the report → `approve` it if you trust it → open it in Claude Code. If you don't trust it, leave it blocked (or delete it).

---

## Reading the report

Every finding has a risk level and a *"What to check"* line:

| Risk | Means |
|------|-------|
| 🔴 **HIGH** | Can run code/commands on your machine — a program an `.mcp.json` launches, a hook that auto-runs a command, or a permission rule that pre-approves commands. Read these before approving. |
| 🟠 **MEDIUM** | External connections or hidden settings — an MCP server that calls a website, or settings that set environment variables. |
| 🟢 **LOW** | Adds instructions Claude can load — skills, agents, slash-commands. Usually harmless; skim them. |

The report opens with a one-line **verdict** and counts, then lists findings grouped HIGH → MEDIUM → LOW.

---

## What it detects

It walks the target and flags every MCP config file, `.claude/` directory, `.claude-plugin/` directory, and `hooks/hooks.json`, skipping the folders `.git`, `node_modules`, `.venv`, `dist`, `build`, `__pycache__` and already-quarantined items (config inside those folders is not examined).

- **Servers:** each server is classified by whether it runs a local command (HIGH) or calls a remote service (MEDIUM), and by whether it passes credentials.
- **Settings:** flagged for hooks, permission allow-rules, auto-enable switches, the `bypassPermissions` default mode, and settings that run a command by themselves (`statusLine`, `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`). Skills, agents and commands are listed at any folder depth. Names are matched ignoring case (`.MCP.JSON`, `.Claude`).
- **Links:** symbolic links and junctions are never followed. A link inside a `.claude` or `.claude-plugin` folder is reported as high risk (the first 20 per folder), a link with a config name is quarantined as a link, and other links in the target are skipped.
- **Suspicious by default:** malformed, unreadable or oversized (over 2 MiB) JSON config is treated as suspicious, never benign.
- **What is shown:** `env` and header values are never printed (key names only), and web addresses are reduced to the host the address really connects to, with credentials, query, fragment and any path containing `@` hidden. Hook commands, permission rules and server command lines are shown as written so you can judge them.
- **Safe display:** text from the target is escaped before printing, so control characters cannot disguise the report.

---

## Where things live

| Thing | Location |
|-------|----------|
| The engine | `scripts/config_guard.py` (inside this skill) |
| Tests | `scripts/test_config_guard.py` |
| Approval ledger | `ledger.json` inside the `config-guard` state folder (default: the `.claude` folder in your home directory; the home folder comes from `USERPROFILE` on Windows or `HOME` elsewhere; override the state folder with `CONFIG_GUARD_HOME`) |
| Saved reports | the `reports` folder inside that state folder |
| Quarantined items | renamed in place: `<name>.cfgguard-quarantine` next to the original |

---

## Safety & reversibility

- **The tool never executes anything from the target.** It only *reads* text/JSON (size-capped) and *renames* files; it never follows links found inside the target and makes no network calls. Besides those renames it writes only its own ledger and saved reports. The tests run it with `python -I` (isolated mode) so the folder it is run from cannot inject code.
- **`scan` is read-only for the scanned folder.** It saves a copy of the report in config-guard's own state folder.
- **`guard` refuses to claim a block it could not make.** If an item cannot be moved aside (for example a file with the quarantine name already exists next to it, or a program holds it open), it is listed as *NOT QUARANTINED* with the reason and the command exits with status 1.
- **`guard` will not touch your own Claude folder.** A folder that is or contains your `.claude` folder or the state folder is refused (exit 2).
- **Errors are one line.** An unwritable state folder or ledger prints a single `config-guard:` line and exits 2. If the ledger cannot be saved after items were moved aside, they stay blocked and the message says so; if it cannot be saved after an approve, the message says the approval was not recorded and a re-run records it.
- **`approve` only restores what you were shown.** If an item's content changed while it was quarantined, it stays blocked and the command exits with status 1.
- **Quarantine is fully reversible.** `approve` restores the exact files; to undo by hand, rename `<name>.cfgguard-quarantine` back (drop the suffix).
- **Pair it with Claude Code's own prompt.** Keep `enableAllProjectMcpServers` unset so Claude still asks before enabling a repo's MCP servers. config-guard is the belt; that prompt is the suspenders.

---

## Contributing

To *use* the skill you need nothing below — the clone above is enough. For changes, run the test suite from the skill folder:

```bash
cd scripts && python -m unittest -v
```

Tests build temp fixture repos, then assert the full lifecycle (`scan` moves nothing, `guard` quarantines, `approve` restores, re-`guard` leaves approved items alone, a changed file gets re-quarantined) plus edge cases: links, a pre-existing quarantine name, tampering between `guard` and `approve`, a damaged ledger, oversized or malformed config, secret handling, and hostile control characters.

## License

Released under the MIT License. See the [LICENSE](LICENSE) file.
