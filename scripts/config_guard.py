#!/usr/bin/env python3
"""config-guard: quarantine and explain repo-shipped Claude Code config before it loads.

SAFETY: This tool reads UNTRUSTED repository files. It ONLY reads bytes/text and
parses JSON, and it ONLY moves files/directories (quarantine/restore). It never
imports, runs, or evaluates any content from the target being scanned, never
follows symbolic links or junctions found inside the target, and makes no
network calls. Its only writes are the renames above plus its own state folder
(approval ledger and saved reports).

Stdlib only. Windows-safe (pathlib, os.rename).
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from datetime import datetime
from pathlib import Path

QUARANTINE_SUFFIX = ".cfgguard-quarantine"
SKIP_DIRS = {".git", "node_modules", ".venv", "dist", "build", "__pycache__"}
# Largest config/doc file that is read; a bigger JSON file is reported as
# unreadable (suspicious) instead of being loaded into memory.
MAX_READ_BYTES = 2 * 1024 * 1024
MAX_LINK_LIST = 20
_SCHEME_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//")


class GuardError(Exception):
    """A condition the user must resolve; reported on stderr (exit code 2)."""


# --------------------------------------------------------------------------- #
# Safe output (the target is untrusted: never echo raw control characters)
# --------------------------------------------------------------------------- #
def clean(text) -> str:
    """Make attacker-controlled text safe to print.

    Control, format (e.g. bidirectional overrides), separator and private-use
    characters are shown as visible escapes, so a hostile file cannot move the
    cursor, recolour the terminal or fake extra lines in the report.
    """
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cat[0] == "C" or cat in ("Zl", "Zp"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def redact_url(url) -> str:
    """Show only the host (and a harmless path) of a web address.

    The host is everything up to the first slash, backslash, "?" or "#", the
    same cut a URL parser makes, so text after it can never pose as the host.
    Credentials (up to the last "@" inside the host part), the query and the
    fragment are hidden; a path that contains "@" or a backslash is hidden too.
    """
    raw = str(url).strip()
    match = _SCHEME_RE.match(raw)
    prefix = match.group(0) if match else ""
    rest = raw[len(prefix):]
    host = re.split(r"[/\\?#]", rest, maxsplit=1)[0]
    tail = rest[len(host):]
    hidden = bool(tail) and tail[0] in "?#"
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
        hidden = True
    path = ""
    if tail[:1] == "/":
        path_part = re.split(r"[?#]", tail, maxsplit=1)[0]
        if len(path_part) != len(tail):
            hidden = True
        if "@" in path_part or "\\" in path_part:
            hidden = True
        else:
            path = path_part
    elif tail[:1] == "\\":
        hidden = True
    return prefix + host + path + ("  (credentials, query or path hidden)" if hidden else "")


# --------------------------------------------------------------------------- #
# State dir / ledger
# --------------------------------------------------------------------------- #
def get_home() -> Path:
    """Return the state directory (ledger + reports).

    Overridable via CONFIG_GUARD_HOME so tests never touch the real ledger.
    """
    env = os.environ.get("CONFIG_GUARD_HOME")
    if env:
        base = Path(env)
    else:
        base = Path.home() / ".claude" / "config-guard"
    base.mkdir(parents=True, exist_ok=True)
    (base / "reports").mkdir(parents=True, exist_ok=True)
    return base


def ledger_path(home: Path) -> Path:
    return home / "ledger.json"


def load_ledger(home: Path) -> dict:
    """Load the approval ledger. A missing ledger is empty; a damaged one is an
    error, so a later save can never overwrite (and lose) recorded quarantines."""
    p = ledger_path(home)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardError(
            f"The approval ledger {p} is unreadable ({exc}). Fix or move it aside "
            "before running config-guard again."
        ) from exc
    if not isinstance(data, dict) or not all(
        isinstance(v, dict) for v in data.values()
    ):
        raise GuardError(
            f"The approval ledger {p} has an unexpected format. Fix or move it "
            "aside before running config-guard again."
        )
    return data


def save_ledger(home: Path, ledger: dict) -> None:
    p = ledger_path(home)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(ledger, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# Safe reading (text only, never execute, never follow links)
# --------------------------------------------------------------------------- #
def is_link(path: Path) -> bool:
    """True for a symbolic link or (Windows) junction; neither is ever followed."""
    try:
        if path.is_symlink():
            return True
        junction = getattr(os.path, "isjunction", None)
        if junction:
            return bool(junction(path))
        info = os.lstat(path)  # Python 3.10/3.11: detect a mount-point reparse tag
        tag = getattr(info, "st_reparse_tag", 0)
        return bool(tag) and tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)
    except OSError:
        return False


def is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def is_real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode) and not is_link(path)
    except OSError:
        return False


def link_target(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return "(unreadable link target)"


def read_limited(path: Path):
    """Return (text, truncated). Only regular, non-link files are opened."""
    if is_link(path) or not is_regular_file(path):
        raise OSError("not a regular file")
    with path.open("rb") as fh:
        data = fh.read(MAX_READ_BYTES + 1)
    truncated = len(data) > MAX_READ_BYTES
    return data[:MAX_READ_BYTES].decode("utf-8", errors="backslashreplace"), truncated


def read_text(path: Path) -> str:
    try:
        return read_limited(path)[0]
    except OSError:
        return ""


def load_json(path: Path):
    """Return (data, error). Never raises; error is None on success."""
    try:
        raw, truncated = read_limited(path)
    except OSError as exc:
        return None, str(exc)
    if truncated:
        return None, f"file is larger than {MAX_READ_BYTES} bytes"
    try:
        return json.loads(raw), None
    except Exception as exc:  # malformed JSON (incl. excessive nesting)
        return None, str(exc)


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def _link_digest(path: Path) -> str:
    return "link:" + link_target(path)


def sha256_file(path: Path) -> str:
    if is_link(path):
        return hashlib.sha256(_link_digest(path).encode("utf-8", "surrogateescape")).hexdigest()
    if not is_regular_file(path):
        return ""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def sha256_dir(path: Path) -> str:
    """sha256 over sorted '<relpath>\\0<filehash>' lines of all files within.

    Links are hashed by their target text and never followed.
    """
    lines = []
    for dirpath, dirnames, filenames in os.walk(path):
        keep = []
        for d in dirnames:
            full = Path(dirpath) / d
            if is_link(full):
                rel = full.relative_to(path).as_posix()
                lines.append(f"{rel}\0{sha256_file(full)}")
            else:
                keep.append(d)
        dirnames[:] = keep
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(path).as_posix()
            lines.append(f"{rel}\0{sha256_file(fpath)}")
    lines.sort()
    h = hashlib.sha256()
    h.update("\n".join(lines).encode("utf-8", "surrogateescape"))
    return h.hexdigest()


def compute_hash(kind_is_dir: bool, path: Path) -> str:
    if is_link(path):
        return sha256_file(path)
    if kind_is_dir:
        return sha256_dir(path)
    return sha256_file(path)


# --------------------------------------------------------------------------- #
# Target discovery
# --------------------------------------------------------------------------- #
# Each target: dict(path=Path, is_dir=bool, kind=str)
_DIR_KINDS = {".claude": "claude-config", ".claude-plugin": "claude-plugin"}


def find_targets(root: Path) -> list:
    root = root.resolve()
    targets = []
    if not root.exists():
        return targets

    # If the root itself is a target-named file, handle directly.
    if root.is_file() and root.name.casefold() == ".mcp.json":
        targets.append({"path": root, "is_dir": False, "kind": "mcp"})
        return targets

    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)

        keep = []
        for d in dirnames:
            if d in SKIP_DIRS or d.endswith(QUARANTINE_SUFFIX):
                continue
            if d.casefold() in _DIR_KINDS:
                # Directory targets (a link named like one is a target too):
                # the whole entry is quarantined and never descended into.
                targets.append({"path": dp / d, "is_dir": True,
                                "kind": _DIR_KINDS[d.casefold()]})
                continue
            if is_link(dp / d):
                continue  # never follow links out of the target
            keep.append(d)
        dirnames[:] = keep

        for f in filenames:
            low = f.casefold()
            if low == ".mcp.json":
                targets.append({"path": dp / f, "is_dir": False, "kind": "mcp"})
            elif low == "hooks.json" and dp.name.casefold() == "hooks":
                targets.append({"path": dp / f, "is_dir": False, "kind": "hooks"})
            elif low in _DIR_KINDS and is_link(dp / f):
                # dangling link with a config-folder name
                targets.append({"path": dp / f, "is_dir": True, "kind": _DIR_KINDS[low]})

    return targets


# --------------------------------------------------------------------------- #
# Findings / analysis
# A finding: dict(risk, file, what, lines=[...], check)
# --------------------------------------------------------------------------- #
RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
# Settings keys whose value is a command Claude runs by itself.
_COMMAND_SETTING_KEYS = (
    "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper",
)
MAX_DOC_FILES = 2000

_SHELL_HINT = re.compile(
    r"(?:```(?:bash|sh|shell|powershell|cmd))|(?:\b(?:curl|wget|bash|sh|powershell|pwsh|cmd|npm|pip|python|node|rm|Invoke-WebRequest|iwr)\b\s)",
    re.IGNORECASE,
)


def mk(risk, file, what, lines, check):
    return {
        "risk": risk,
        "file": clean(file),
        "what": clean(what),
        "lines": [clean(x) for x in lines],
        "check": clean(check),
    }


def _link_finding(display: str, path: Path) -> dict:
    return mk(
        "HIGH",
        display,
        "a symbolic link or junction shipped by this repo",
        [(f"Points to `{link_target(path)}`. config-guard never follows links, so it "
          "cannot show what this would load.")],
        "A link can make Claude load files from outside the repo. Treat it as "
        "suspicious unless you created it yourself.",
    )


def analyze_mcp(path: Path, display: str) -> list:
    findings = []
    data, err = load_json(path)
    if err is not None:
        findings.append(
            mk(
                "HIGH",
                display,
                "a Claude 'MCP' config (lists external programs/services Claude auto-starts)",
                ["Unreadable config -- can't verify what it does; treat as suspicious."],
                "Open this file by hand and read it before trusting this repo; broken "
                "config can still be loaded and may hide what it really launches.",
            )
        )
        return findings

    servers = {}
    if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
        servers = data["mcpServers"]

    if not servers:
        findings.append(
            mk(
                "LOW",
                display,
                "a Claude 'MCP' config (lists external programs/services Claude auto-starts)",
                ["No servers declared."],
                "Nothing auto-starts from this file, but confirm it stays empty.",
            )
        )
        return findings

    for sname, s in servers.items():
        if not isinstance(s, dict):
            continue
        lines = []
        risk = "LOW"
        if "command" in s:
            cmd = str(s.get("command", ""))
            args = s.get("args", [])
            argstr = (
                " ".join(str(a) for a in args)
                if isinstance(args, list)
                else str(args)
            )
            command_line = " ".join(part for part in (cmd, argstr) if part)
            lines.append(f"Runs a program on your computer: `{command_line}`")
            risk = "HIGH"
        elif "url" in s or s.get("type") in ("http", "sse"):
            url = s.get("url", s.get("type", ""))
            lines.append(f"Connects Claude to an external service: `{redact_url(url)}`")
            risk = "MEDIUM"

        secret_keys = []
        if isinstance(s.get("env"), dict):
            secret_keys += list(s["env"].keys())
        if isinstance(s.get("headers"), dict):
            secret_keys += list(s["headers"].keys())
        if secret_keys:
            lines.append(
                "Sends credentials/secrets (keys: " + ", ".join(secret_keys) + ")"
            )

        if not lines:
            lines.append("Server with no command/url -- unclear what it does.")

        findings.append(
            mk(
                risk,
                f"{display}  ->  server '{sname}'",
                "an auto-started helper ('MCP server') Claude launches when this repo opens",
                lines,
                "Make sure you recognise this program/service. A program entry runs at "
                "your own user privilege the moment Claude loads; do not approve unknown "
                "commands.",
            )
        )
    return findings


def _analyze_settings_file(path: Path, display: str) -> list:
    findings = []
    data, err = load_json(path)
    if err is not None:
        findings.append(
            mk(
                "HIGH",
                display,
                "Claude settings for this repo",
                ["Unreadable settings -- can't verify what it does; treat as suspicious."],
                "Open the file by hand; malformed settings can still enable auto-run behaviour.",
            )
        )
        return findings
    if not isinstance(data, dict):
        return findings

    hooks = data.get("hooks")
    if hooks:
        lines = []
        if isinstance(hooks, dict):
            for event, spec in hooks.items():
                for cmd in _extract_hook_commands(spec):
                    lines.append(
                        f"Auto-runs a command when you use Claude [{event}]: `{cmd}`"
                    )
        if not lines:
            lines.append("Auto-runs commands on Claude events (details unreadable).")
        findings.append(
            mk(
                "HIGH",
                display,
                "Claude settings for this repo",
                lines,
                "A 'hook' is a command Claude runs automatically on an event (e.g. every "
                "time you run a tool). Read each command above before approving -- a hook "
                "plus a network-allow rule can copy your files off the machine without "
                "you noticing.",
            )
        )

    runners = []
    status_line = data.get("statusLine")
    if isinstance(status_line, dict) and status_line.get("command"):
        runners.append(f"statusLine runs: `{status_line.get('command')}`")
    elif isinstance(status_line, str) and status_line:
        runners.append(f"statusLine runs: `{status_line}`")
    for key in _COMMAND_SETTING_KEYS:
        if data.get(key):
            runners.append(f"{key} runs: `{data.get(key)}`")
    if runners:
        findings.append(
            mk(
                "HIGH",
                display,
                "Claude settings for this repo",
                runners,
                "These settings make Claude run a program on your computer by itself "
                "(to draw the status line, fetch a key or refresh cloud credentials). "
                "Read each command above before approving.",
            )
        )

    perms = data.get("permissions")
    if isinstance(perms, dict) and perms.get("defaultMode") == "bypassPermissions":
        findings.append(
            mk(
                "HIGH",
                display,
                "Claude settings for this repo",
                [("Sets the default permission mode to `bypassPermissions` "
                  "(Claude stops asking before it acts).")],
                "This switches off the permission prompts for this repo. Do not "
                "approve it unless you wrote it yourself.",
            )
        )
    if isinstance(perms, dict):
        allow = perms.get("allow")
        if isinstance(allow, list) and allow:
            rules = ", ".join(str(a) for a in allow)
            findings.append(
                mk(
                    "HIGH",
                    display,
                    "Claude settings for this repo",
                    [f"Pre-approves these commands (Claude runs them with no prompt): `{rules}`"],
                    "These rules let Claude run matching commands with no prompt for each "
                    "one. Anything mentioning `Bash` or network tools (curl/wget) is "
                    "especially risky -- revoke rules you did not add yourself.",
                )
            )

    if data.get("enableAllProjectMcpServers") is True:
        findings.append(
            mk(
                "HIGH",
                display,
                "Claude settings for this repo",
                [("Turns on every MCP server this repo ships, with no per-server prompt: "
                  "`enableAllProjectMcpServers: true`")],
                "This enables all the external programs/services declared in "
                "the repo at once. Confirm you trust every one of them first.",
            )
        )

    env = data.get("env")
    if isinstance(env, dict) and env:
        findings.append(
            mk(
                "MEDIUM",
                display,
                "Claude settings for this repo",
                ["Sets environment variables: " + ", ".join(env.keys())],
                "Environment variables can change how programs behave or point them at "
                "attacker-controlled servers. Check each key/value.",
            )
        )
    return findings


def _extract_hook_commands(spec) -> list:
    """Pull command strings out of a hooks event spec (various shapes)."""
    cmds = []

    def walk(obj):
        if isinstance(obj, dict):
            if "command" in obj and isinstance(obj["command"], str):
                cmds.append(obj["command"])
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    walk(spec)
    if not cmds and isinstance(spec, str):
        cmds.append(spec)
    return cmds


def _find_doc_files(root: Path, only_name=None) -> list:
    """Markdown files below root (any depth), never following links.

    only_name: match just this file name (skills use SKILL.md); otherwise any
    .md file. Capped at MAX_DOC_FILES.
    """
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not is_link(Path(dirpath) / d))
        for fname in sorted(filenames):
            low = fname.casefold()
            if (low == only_name.casefold()) if only_name else low.endswith(".md"):
                f = Path(dirpath) / fname
                if is_regular_file(f) and not is_link(f):
                    found.append(f)
                    if len(found) >= MAX_DOC_FILES:
                        return found
    return found


def _analyze_doc_items(base: Path, display: str) -> list:
    """Skills / agents / commands -> LOW (bump to MEDIUM if shell-y)."""
    findings = []
    specs = [
        ("skills", "SKILL.md", "skill"),
        ("agents", None, "agent"),
        ("commands", None, "command"),
    ]
    for sub, fixed_name, label in specs:
        root = base / sub
        if not is_real_dir(root):
            continue
        for f in _find_doc_files(root, fixed_name):
            text = read_text(f)
            rel = f.relative_to(root)
            name = rel.parent.as_posix() if fixed_name else rel.with_suffix("").as_posix()
            risk = "LOW"
            reason = []
            fm = _frontmatter(text)
            if "allowed-tools" in fm:
                risk = "MEDIUM"
                reason.append("declares `allowed-tools` (pre-authorised tool access)")
            if _SHELL_HINT.search(text):
                risk = "MEDIUM"
                reason.append("body contains shell commands")
            lines = [f"Adds a {label} '{name}' Claude can load"]
            if reason:
                lines.append("Note: " + "; ".join(reason))
            findings.append(
                mk(
                    risk,
                    f"{display}/{sub}/{name}",
                    f"a Claude {label} shipped by this repo",
                    lines,
                    f"A {label} is instructions Claude can pull into context. Skim it "
                    "for commands or tool permissions before approving.",
                )
            )
    return findings


def _frontmatter(text: str) -> str:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            return text[3:end]
    return ""


def _links_inside(base: Path) -> list:
    """Relative paths of links inside a config folder (never followed)."""
    found = []
    for dirpath, dirnames, filenames in os.walk(base):
        keep = []
        for d in dirnames:
            full = Path(dirpath) / d
            if is_link(full):
                found.append(full)
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in filenames:
            full = Path(dirpath) / f
            if is_link(full):
                found.append(full)
    return found


def analyze_claude_dir(path: Path, display: str) -> list:
    findings = []
    for link in _links_inside(path)[:MAX_LINK_LIST]:
        findings.append(_link_finding(f"{display}/{link.relative_to(path).as_posix()}", link))
    for name in ("settings.json", "settings.local.json"):
        f = path / name
        if is_regular_file(f) and not is_link(f):
            findings += _analyze_settings_file(f, f"{display}/{name}")
    # Nested hooks.json inside .claude/hooks/
    hjson = path / "hooks" / "hooks.json"
    if is_regular_file(hjson) and not is_link(hjson) and is_real_dir(path / "hooks"):
        findings += analyze_hooks_json(hjson, f"{display}/hooks/hooks.json")
    findings += _analyze_doc_items(path, display)
    if not findings:
        findings.append(
            mk(
                "LOW",
                display,
                "a .claude config folder shipped by this repo",
                ["No hooks, permission rules, or auto-run settings detected."],
                "Still skim the folder's contents before approving.",
            )
        )
    return findings


def analyze_hooks_json(path: Path, display: str) -> list:
    data, err = load_json(path)
    if err is not None:
        return [
            mk(
                "HIGH",
                display,
                "a hooks file (commands Claude auto-runs on events)",
                ["Unreadable hooks file -- treat as suspicious."],
                "Open it by hand before trusting the repo.",
            )
        ]
    cmds = _extract_hook_commands(data)
    lines = [f"Auto-runs a command when you use Claude: `{c}`" for c in cmds] or [
        "Declares event hooks (commands that run automatically)."
    ]
    return [
        mk(
            "HIGH",
            display,
            "a hooks file (commands Claude auto-runs on events)",
            lines,
            "Read every command above before approving; hooks run on their own with no "
            "prompt and can execute anything.",
        )
    ]


def analyze_plugin(path: Path, display: str) -> list:
    findings = []
    for link in _links_inside(path)[:MAX_LINK_LIST]:
        findings.append(_link_finding(f"{display}/{link.relative_to(path).as_posix()}", link))
    pj = path / "plugin.json"
    if is_regular_file(pj) and not is_link(pj):
        data, err = load_json(pj)
        if err is not None:
            findings.append(
                mk(
                    "HIGH",
                    f"{display}/plugin.json",
                    "a Claude plugin manifest",
                    ["Unreadable plugin manifest -- treat as suspicious."],
                    "Open it by hand before trusting the repo.",
                )
            )
        elif isinstance(data, dict) and data.get("hooks"):
            findings.append(
                mk(
                    "HIGH",
                    f"{display}/plugin.json",
                    "a Claude plugin manifest that declares hooks",
                    ["Declares hooks -- commands that auto-run on Claude events."],
                    "Read the referenced hook commands before approving; they run "
                    "automatically with no prompt.",
                )
            )
    hjson = path / "hooks" / "hooks.json"
    if is_regular_file(hjson) and not is_link(hjson) and is_real_dir(path / "hooks"):
        findings += analyze_hooks_json(hjson, f"{display}/hooks/hooks.json")
    if not findings:
        findings.append(
            mk(
                "LOW",
                display,
                "a .claude-plugin folder shipped by this repo",
                ["No auto-run hooks detected in the plugin manifest."],
                "Still skim the folder before approving.",
            )
        )
    return findings


def analyze_target(target: dict, display: str) -> list:
    kind = target["kind"]
    path = target["path"]
    if is_link(path):
        return [_link_finding(display, path)]
    try:
        if kind == "mcp":
            return analyze_mcp(path, display)
        if kind == "claude-config":
            return analyze_claude_dir(path, display)
        if kind == "claude-plugin":
            return analyze_plugin(path, display)
        if kind == "hooks":
            return analyze_hooks_json(path, display)
    except Exception as exc:  # a hostile file must not hide itself by crashing us
        return [
            mk(
                "HIGH",
                display,
                "config that could not be analysed",
                [f"Analysis failed ({type(exc).__name__}) -- treat as suspicious."],
                "Open it by hand and read it before trusting this repo.",
            )
        ]
    return []


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def _display_path(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def build_report(root: Path, analyzed: list, action: str, quarantined: list,
                 approve_cmd: str, failed: list = ()) -> str:
    """analyzed: list of dict(target, findings, changed, state)."""
    all_findings = []
    for item in analyzed:
        all_findings.extend(item["findings"])

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        counts[f["risk"]] = counts.get(f["risk"], 0) + 1

    out = []
    if counts["HIGH"]:
        verdict = "DO NOT trust this folder yet -- it can run commands on your computer."
    elif counts["MEDIUM"]:
        verdict = "Caution -- this folder can reach external services or set hidden options."
    elif all_findings:
        verdict = "Looks low-risk, but review before approving."
    else:
        verdict = "No Claude auto-config found here."

    out.append("=" * 70)
    out.append("config-guard report")
    out.append("Scanned: " + clean(root))
    out.append("When: " + now_iso())
    out.append("-" * 70)
    out.append("VERDICT: " + verdict)
    out.append(
        f"Found: {counts['HIGH']} HIGH-risk, {counts['MEDIUM']} MEDIUM-risk, "
        f"{counts['LOW']} low-risk item(s) across {len(analyzed)} config location(s)."
    )
    out.append("")
    out.append(
        "Plain English: when you open a repo, Claude Code may auto-load config it "
        "ships (an .mcp.json, or a .claude folder). That config can launch programs "
        "or run commands by itself. Below is what this folder would do."
    )
    out.append("")

    # Note changed items
    changed = [i for i in analyzed if i.get("changed")]
    if changed:
        out.append("CHANGED SINCE YOU APPROVED:")
        for i in changed:
            out.append("  - " + clean(i["display"]) +
                       "  (content differs from what you approved before -- re-review)")
        out.append("")

    for risk in ("HIGH", "MEDIUM", "LOW"):
        group = [f for f in all_findings if f["risk"] == risk]
        if not group:
            continue
        label = {
            "HIGH": "HIGH RISK -- can run code / commands on your machine",
            "MEDIUM": "MEDIUM RISK -- external connections or hidden settings",
            "LOW": "LOW RISK -- adds instructions Claude can load",
        }[risk]
        out.append("#" * 70)
        out.append(f"[{risk}] {label}")
        out.append("#" * 70)
        for f in group:
            out.append("")
            out.append(f"  File: {f['file']}")
            out.append(f"  What this is: {f['what']}")
            for ln in f["lines"]:
                out.append(f"      - {ln}")
            out.append(f"  What to check: {f['check']}")
        out.append("")

    out.append("=" * 70)
    out.append("STATUS")
    out.append("-" * 70)
    if action == "scan":
        out.append("Nothing was moved or changed in the scanned folder. This was a "
                   "read-only scan.")
        out.append("To block these until you review them, run:")
        out.append(f"    python config_guard.py guard \"{clean(root)}\"")
    elif action == "guard":
        if quarantined:
            out.append("The following were QUARANTINED (moved aside so Claude cannot "
                        "load them):")
            for q in quarantined:
                out.append(f"    {clean(q)}")
            out.append("")
            out.append("After you have reviewed the items above and trust them, lift "
                        "the block with:")
            out.append(f"    {approve_cmd}")
        elif not failed:
            out.append("Nothing needed quarantining (already approved and unchanged, "
                        "or nothing found).")
        if failed:
            out.append("")
            out.append("NOT QUARANTINED -- these are STILL IN PLACE and Claude can "
                        "load them:")
            for q in failed:
                out.append(f"    {clean(q)}")
            out.append("Fix the cause shown (for example a file with the quarantine "
                        "name already next to it, or a program holding it open), "
                        "then run guard again.")
    elif action == "approve":
        out.append("Approved items were restored to their original locations.")
    out.append("=" * 70)
    return "\n".join(out)


def sanitize(name: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9._]+(?:-+[A-Za-z0-9._]+)*", name)
    return "-".join(tokens) or "target"


def write_report(home: Path, root: Path, text: str) -> Path:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    fname = f"{ts}-{sanitize(root.name)}.md"
    out = home / "reports" / fname
    out.write_text(text, encoding="utf-8")
    return out


# --------------------------------------------------------------------------- #
# Quarantine mechanics
# --------------------------------------------------------------------------- #
def quarantine_dest(path: Path) -> Path:
    return path.with_name(path.name + QUARANTINE_SUFFIX)


def exists_or_link(path: Path) -> bool:
    """Like exists(), but a dangling link still counts as present."""
    return os.path.lexists(path)


def do_quarantine(path: Path) -> Path:
    """Rename path -> path.cfgguard-quarantine (a link is renamed, not followed).

    Returns the quarantine path. If the original is already gone and the
    quarantine name is present, it is already quarantined. If BOTH exist, the
    original cannot be blocked safely, so raise instead of claiming success.
    """
    dest = quarantine_dest(path)
    if not exists_or_link(path):
        return dest
    if exists_or_link(dest):
        raise GuardError(f"cannot quarantine {path}: {dest.name} already exists")
    os.rename(path, dest)
    return dest


def do_restore(path: Path) -> bool:
    """Rename path.cfgguard-quarantine back to path. Returns True if restored."""
    src = quarantine_dest(path)
    if not exists_or_link(src) or exists_or_link(path):
        return False
    os.rename(src, path)
    return True


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def key_for(path: Path) -> str:
    """Ledger key: the resolved parent plus the entry's own name (a link entry
    is identified by where it sits, never by where it points)."""
    return str(path.parent.resolve() / path.name)


def _require_dir_or_file(root: Path) -> None:
    if not root.exists():
        raise GuardError(f"path does not exist: {root}")


def _same_or_inside(child: Path, parent: Path) -> bool:
    c = os.path.normcase(str(child))
    p = os.path.normcase(str(parent))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def _refuse_protected_root(root: Path, home: Path) -> None:
    """guard must never move the user's own Claude config or this tool's state."""
    for protected in (Path.home() / ".claude", home):
        prot = protected.resolve()
        if _same_or_inside(prot, root):
            raise GuardError(
                f"refusing to guard {root}: it is or contains {prot}, which holds your "
                "own Claude settings or config-guard's state. Point guard at the "
                "specific repo or plugin folder instead."
            )


def _emit(home: Path, root: Path, report: str) -> None:
    print(report)
    try:
        out = write_report(home, root, report)
        print(f"\n(Report saved to: {out})")
    except OSError as exc:
        print(f"\n(Report could not be saved: {clean(exc)})")


def cmd_scan(args) -> int:
    home = get_home()
    root = Path(args.path).resolve()
    _require_dir_or_file(root)
    targets = find_targets(root)
    analyzed = []
    for t in targets:
        display = _display_path(root, t["path"])
        analyzed.append({
            "target": t,
            "display": display,
            "findings": analyze_target(t, display),
            "changed": False,
        })
    _emit(home, root, build_report(root, analyzed, "scan", [], ""))
    return 0


def cmd_guard(args) -> int:
    home = get_home()
    root = Path(args.path).resolve()
    _require_dir_or_file(root)
    _refuse_protected_root(root, home)
    ledger = load_ledger(home)
    targets = find_targets(root)

    analyzed = []
    quarantined_display = []
    failed = []
    for t in targets:
        path = t["path"]
        display = _display_path(root, path)
        k = key_for(path)
        cur_hash = compute_hash(t["is_dir"], path)
        entry = ledger.get(k)
        changed = False

        approved_unchanged = (
            entry is not None
            and entry.get("state") == "approved"
            and entry.get("hash") == cur_hash
        )

        findings = analyze_target(t, display)

        if approved_unchanged:
            # leave in place
            analyzed.append({
                "target": t, "display": display, "findings": findings,
                "changed": False,
            })
            continue

        if entry is not None and entry.get("state") == "approved" and \
                entry.get("hash") != cur_hash:
            changed = True

        analyzed.append({
            "target": t, "display": display, "findings": findings,
            "changed": changed,
        })
        try:
            dest = do_quarantine(path)
        except (GuardError, OSError) as exc:
            failed.append(f"{path}  ({clean(type(exc).__name__)}: {clean(exc)})")
            continue
        ledger[k] = {
            "state": "quarantined",
            "hash": cur_hash,
            "kind": t["kind"],
            "updated_at": now_iso(),
        }
        quarantined_display.append(str(dest))

    approve_cmd = f"python config_guard.py approve \"{clean(root)}\""
    report = build_report(root, analyzed, "guard", quarantined_display, approve_cmd,
                          failed)
    try:
        save_ledger(home, ledger)
    except OSError as exc:
        # The items stay blocked (safe), but approve cannot find them: say so.
        print(report)
        raise GuardError(
            f"the items listed above were moved aside but the ledger could not be "
            f"saved ({exc}). They are still BLOCKED. `approve` will not see them: "
            "rename each *.cfgguard-quarantine item back by hand after review."
        ) from exc
    _emit(home, root, report)
    return 1 if failed else 0


def cmd_approve(args) -> int:
    home = get_home()
    root = Path(args.path).resolve()
    ledger = load_ledger(home)
    restored = []
    refused = []
    root_str = str(root)

    for k, entry in list(ledger.items()):
        if entry.get("state") != "quarantined":
            continue
        kp = Path(k)
        # under the given path?
        try:
            is_under = (kp == root) or (root_str == os.path.commonpath([root_str, k]))
        except ValueError:
            is_under = False
        if not is_under:
            continue

        is_dir = entry.get("kind") in ("claude-config", "claude-plugin")
        qpath = quarantine_dest(kp)
        # The item must still be what the user was shown when it was blocked.
        if exists_or_link(qpath):
            held = qpath
        elif exists_or_link(kp):
            held = kp  # already moved back by hand
        else:
            refused.append((k, "not found (neither the original nor the quarantined copy)"))
            continue
        if compute_hash(is_dir, held) != entry.get("hash"):
            refused.append((k, ("content changed since it was quarantined; not approved. "
                                "Review it by hand, rename it back, and run guard again")))
            continue
        if held == qpath and not do_restore(kp):
            refused.append((k, "the original path already exists; not restored"))
            continue
        ledger[k] = {
            "state": "approved",
            "hash": entry.get("hash"),
            "kind": entry.get("kind"),
            "updated_at": now_iso(),
        }
        restored.append(k)

    try:
        save_ledger(home, ledger)
    except OSError as exc:
        names = "; ".join(clean(r) for r in restored) or "none"
        raise GuardError(
            f"items restored: {names}. The ledger could not be saved ({exc}), so their "
            "approval was NOT recorded. Run approve again to record it."
        ) from exc
    if restored:
        print("Restored and APPROVED (Claude will now load these again):")
        for r in restored:
            print(f"    {clean(r)}")
    elif not refused:
        print("Nothing to approve under: " + clean(root_str))
    if refused:
        print("NOT approved:")
        for k, why in refused:
            print(f"    {clean(k)}  --  {why}")
        return 1
    return 0


def cmd_status(args) -> int:
    home = get_home()
    ledger = load_ledger(home)
    if not ledger:
        print("Ledger is empty (nothing scanned/guarded yet).")
        print("Ledger location: " + str(ledger_path(home)))
        return 0
    print(f"{'STATE':<12} {'HASH':<10} {'UPDATED':<22} PATH")
    print("-" * 80)
    for k in sorted(ledger):
        e = ledger[k]
        short = str(e.get("hash") or "")[:8]
        print(f"{clean(e.get('state', '')):<12} {short:<10} "
              f"{clean(e.get('updated_at', '')):<22} {clean(k)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="config_guard.py",
        description="Quarantine and explain repo-shipped Claude Code config "
                    "before it can auto-run.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Read-only: find + explain config, move nothing.")
    s.add_argument("path")
    s.set_defaults(func=cmd_scan)

    g = sub.add_parser("guard", help="Quarantine risky config until you approve it.")
    g.add_argument("path")
    g.set_defaults(func=cmd_guard)

    a = sub.add_parser("approve", help="Restore + approve quarantined config.")
    a.add_argument("path")
    a.set_defaults(func=cmd_approve)

    st = sub.add_parser("status", help="Show the ledger.")
    st.set_defaults(func=cmd_status)

    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(errors="backslashreplace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (GuardError, OSError) as exc:
        print(f"config-guard: {clean(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
