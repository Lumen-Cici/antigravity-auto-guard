#!/usr/bin/env python3
"""
Antigravity Auto Guard — Mode-Aware PreToolUse Safety Hook

Simulates Antigravity's "Auto" approval experience on top of "Request Review"
without interfering with "Turbo" mode:

  - Green light  -> "auto_approve" : skips prompts in Request Review & runs freely in Turbo
  - Yellow/Other -> "allow"        : defers to the active preset
                                     (Request Review -> prompts; Turbo -> runs freely)
  - Red light    -> "deny"         : hard safety floor across modes (configurable to "allow")

Includes a quote-aware safe-chaining parser so read-only pipelines (|),
multi-line safe queries (\\n / ; / &&), quoted regex alternations ("a|b"),
and harmless null/stderr redirections (2>$null, 2>/dev/null, 2>&1) pass
automatically when every atomic segment is allowlisted.

Zero third-party dependencies. Python 3.9+ standard library only.
Cross-platform: Windows, macOS, and Linux.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

__version__ = "1.1.0"

# ==============================================================================
# Paths & Environment
# ==============================================================================

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = SCRIPT_DIR / "config.json"
DEFAULT_LOG_PATH = SCRIPT_DIR / "audit.log"
GLOBAL_HOOKS_JSON_PATH = Path.home() / ".gemini" / "config" / "hooks.json"

VALID_DECISIONS = {"auto_approve", "allow", "ask", "force_ask", "deny"}

# ==============================================================================
# Default Configuration
# ==============================================================================

DEFAULT_CONFIG: dict[str, Any] = {
    # Green-light decision: skips Request Review confirmation popups
    "green_decision": "auto_approve",
    # Yellow-light & unknown-tool decision:
    # "allow" defers to the active Antigravity preset (Request Review -> ask, Turbo -> run)
    "defer_decision": "allow",
    # Red-light decision:
    # "deny" enforces a hard safety floor even in Turbo (matches native Deny > Turbo).
    # Set to "allow" if you want 100% unrestricted Turbo (Request Review will prompt instead).
    "red_decision": "deny",
    # Workspace sensitive credential files (.env, .pem, .key, id_rsa, etc.):
    # "allow" respects Turbo; "force_ask" always prompts regardless of mode.
    "sensitive_file_decision": "allow",
    # Protect hooks.json, guard.py, and config.json from agent tampering
    "self_protect": True,
    # Quote-aware safe chaining & read-only pipelines:
    # true  -> auto-approve multi-line / ; / && / | when EVERY segment is green/read-only
    # false -> strict single-command mode (any unquoted chaining/pipe defers to active mode)
    "allow_safe_chaining": True,
    # Maximum total segments allowed in a chained/piped command for auto-approval
    "max_chain_segments": 12,
    # Additional directories treated as safe workspace write roots
    "extra_safe_write_dirs": [],
    # Additional forbidden path prefixes (red-light)
    "extra_forbidden_path_prefixes": [],
    # Additional regexes for green-light commands (strings)
    "extra_green_cmd_regexes": [],
    # Additional regexes for read-only pipeline filter segments (after |)
    "extra_green_pipe_filters": [],
    # Additional yellow-light rules: [["<regex>", "<reason>"], ...]
    "extra_yellow_cmd_patterns": [],
    # Additional red-light rules: [["<regex>", "<reason>"], ...]
    "extra_red_cmd_patterns": [],
    # Audit log settings
    "audit_log": {
        "enabled": True,
        "path": "",
        "max_bytes": 2 * 1024 * 1024,  # 2 MiB auto-rotation
    },
}

# ==============================================================================
# Built-in Cross-Platform Rules
# ==============================================================================

WINDOWS_FORBIDDEN_PATHS = [
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Boot",
    r"C:\Recovery",
    r"C:\System Volume Information",
    r"C:\$Recycle.Bin",
]

POSIX_FORBIDDEN_PATHS = [
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/System",
    "/Library",
    "/Applications",
]

CREDENTIAL_DIR_SUFFIXES = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
]

SENSITIVE_FILENAMES = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
)
SENSITIVE_EXTENSIONS = (".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks")

# Red-light command patterns (catastrophic / system-destructive / anti-tamper)
RED_CMD_PATTERNS: list[tuple[str, str]] = [
    # Disk / partition / bootloader / raw device destruction
    (
        r"(?i)(?:^|[\s;&|])(diskpart|bcdedit|bootrec|cipher\s+/w|vssadmin|wbadmin|mkfs(\.[a-z0-9]+)?|fdisk|parted)\b",
        "Disk, partition, or bootloader management command is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])format(\.com|\.exe)?\s+[a-z]:",
        "Disk formatting command is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])dd\s+.*of=/dev/",
        "Raw block device write via dd is blocked",
    ),
    # Windows registry, ACLs, services, power
    (
        r"(?i)(?:^|[\s;&|])(regedit|reg(\.exe)?\s+(delete|add|import|restore|unload))\b",
        "Windows registry modification is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])(Remove-ItemProperty|Set-ItemProperty)\b.*(HKLM:|HKCU:|Registry::)",
        "PowerShell registry modification is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])(icacls|takeown|cacls|Set-Acl|Set-ExecutionPolicy)\b",
        "System permission or execution policy modification is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])(shutdown|reboot|halt|poweroff|Stop-Computer|Restart-Computer|logoff)\b",
        "System shutdown/reboot/logoff command is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])(sc(\.exe)?\s+(delete|config|stop)|Stop-Service|Remove-Service|net\s+(user|localgroup))\b",
        "System service or user account modification is blocked",
    ),
    (
        r"(?i)(?:^|[\s;&|])Clear-RecycleBin\b",
        "Emptying Recycle Bin is blocked",
    ),
    # Obfuscated / remote pipe-to-shell execution
    (
        r"(?i)\b(Invoke-Expression|iex)\b",
        "Dynamic string execution (Invoke-Expression/iex) is blocked",
    ),
    (
        r"(?i)(powershell|pwsh)(\.exe)?\s+.*(-enc|-encodedcommand)\b",
        "Base64-encoded PowerShell execution is blocked",
    ),
    (
        r"(?i)(curl|wget)\b.*\|\s*(sh|bash|zsh|fish|pwsh|powershell)\b",
        "Piping remote download directly into a shell is blocked",
    ),
    # Catastrophic recursive deletion
    (
        r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/(\s|$)|/\*|~|[a-z]:[\\/](\s|$)|\.\.|\*)",
        "High-risk recursive forced deletion is blocked",
    ),
    (
        r"(?i)\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(/(\s|$)|/\*|~|[a-z]:[\\/](\s|$)|\.\.|\*)",
        "High-risk recursive forced deletion is blocked",
    ),
    (
        r"(?i)\b(rd|rmdir)\s+/[sq].*([a-z]:\\windows|[a-z]:\\program|[a-z]:\\\s*$|\.\.)",
        "Recursive deletion of system or parent directory is blocked",
    ),
    (
        r"(?i)\bRemove-Item\b.*-Recurse.*([a-z]:\\windows|[a-z]:\\program|\.\.|[a-z]:\\['\"]?\s*$)",
        "Recursive deletion of system or parent directory is blocked",
    ),
    # Irreversible Git history / worktree destruction
    (
        r"(?i)\bgit\s+push\s+.*(--force|-f)\b",
        "git push --force is blocked",
    ),
    (
        r"(?i)\bgit\s+reset\s+--hard\b",
        "git reset --hard is blocked (may discard uncommitted work)",
    ),
    (
        r"(?i)\bgit\s+clean\s+-[a-z]*f[a-z]*d",
        "git clean -fd is blocked (permanently deletes untracked files)",
    ),
]

SELF_PROTECT_CMD_PATTERNS: list[tuple[str, str]] = [
    (
        r"(?i)(\\.gemini\\config\\hooks\.json|/\.gemini/config/hooks\.json|\.agents[\\/]hooks\.json)",
        "Modifying hooks.json via shell command is blocked by self-protection",
    ),
]

SYSTEM_PATH_RE = re.compile(
    r"(?i)(c:\\windows|c:/windows|system32|syswow64|c:\\program files|c:/program files|c:\\programdata|hklm:|hkcu:|(?:^|[\s'\"])/(etc|usr|bin|sbin|boot|dev|System|Library)(?:/|[\s'\"]|$))"
)

WRITE_OR_DELETE_HINT_RE = re.compile(
    r"(?i)(\b(del|erase|rm|rmdir|rd|ri|remove-item|clear-content|clc|move-item|mv|move|copy-item|cp|copy|set-content|add-content|out-file|new-item|ni|ren|rename-item|chmod|chown|truncate|tee|dd|sed\s+-i)\b|>>?)"
)

# Yellow-light command patterns (deferred via DEFER_DECISION: ask in Request Review, run in Turbo)
# Note: Chaining/piping/redirection is evaluated structurally by the quote-aware parser below.
YELLOW_CMD_PATTERNS: list[tuple[str, str]] = [
    # File deletion / move / truncation
    (
        r"(?i)(?:^|[\s;&|])(rm|del|erase|rd|rmdir|ri|Remove-Item|Clear-Content|clc|Clear-Item|mv|move|Move-Item|unlink|shred)\b",
        "File delete/clear/move operation deferred to active mode",
    ),
    # Git mutating / remote operations
    (
        r"(?i)\bgit\s+(push|commit|rebase|merge|clean|reset|restore|checkout\s+--|branch\s+-[dD]|tag\s+-d|stash\s+(drop|clear))\b",
        "Mutating Git operation deferred to active mode",
    ),
    # Package managers & dependency changes
    (
        r"(?i)\b(pip|pip3|uv\s+pip|conda|mamba|npm|pnpm|yarn|bun|cargo|go|brew|apt|apt-get|dnf|yum|pacman|choco|winget|scoop)\s+(install|i|add|uninstall|remove|rm|upgrade|update|purge)\b",
        "Package install/remove/upgrade deferred to active mode",
    ),
    # Privilege escalation / container / hardware flashing
    (
        r"(?i)(?:^|[\s;&|])(sudo|doas|runas|openocd|st-flash|STM32_Programmer_CLI|pyocd|jlink|esptool|avrdude)\b",
        "Privileged or hardware flashing command deferred to active mode",
    ),
    # Inline script or subshell execution
    (
        r"(?i)\b(python|python3|py)\s+.*-c\b",
        "Inline Python execution deferred to active mode",
    ),
    (
        r"(?i)\b(node|deno|bun|ruby|perl|php|bash|sh|zsh|powershell|pwsh|cmd)(\.exe)?\s+.*(-e|--eval|-c|-command|/c)\b",
        "Inline script or subshell execution deferred to active mode",
    ),
]

# Green-light command allowlist (first segment of a statement)
DEFAULT_GREEN_CMD_REGEXES: list[str] = [
    # 1. Read-only filesystem inspection, text search & environment queries
    r"(?i)^(dir|ls|pwd|Get-Location|Get-ChildItem|gci|Get-Content|gc|cat|head|tail|wc|stat|file|type|Select-String|sls|rg|grep|findstr|where(\.exe)?|which|tree|Test-Path|Get-Item|Get-Date|Get-Command|Measure-Object|echo|Write-Output|Write-Host)\b",
    # 2. Safe workspace directory navigation (out-of-workspace paths & '..' are blocked globally)
    r"(?i)^(cd|Set-Location|sl)\s+\S+",
    # 3. Read-only Git inspection
    r"(?i)^git\s+(status|diff|log|show|rev-parse|describe|remote\s+-v|branch(\s+(-a|-r|--list))?|tag(\s+-l)?|ls-files)\b",
    # 4. Tool version checks
    r"(?i)^(python|python3|py|node|npm|pnpm|yarn|bun|go|rustc|cargo|gcc|g\+\+|clang|arm-none-eabi-gcc|arm-none-eabi-g\+\+|cmake|make|ninja|xelatex|pdflatex|lualatex|latexmk|typst|pandoc|pio|git)(\.exe|\.cmd)?\s+(--version|-v|-V|version)\s*$",
    # 5. Safe local build, syntax check, lint, typecheck, and test runners
    r"(?i)^(pytest|python(\.exe)?|python3)\s+-m\s+(pytest|unittest|flake8|ruff|mypy|py_compile|pip\s+(list|show))\b",
    r"(?i)^(pytest|ruff\s+check|flake8|mypy|black\s+--check)\b",
    r"(?i)^node(\.exe)?\s+--check\b",
    r"(?i)^(npm|pnpm|yarn|bun)(\.cmd)?\s+(test|run\s+(test|build|lint|typecheck|check))\b",
    r"(?i)^(cargo\s+(check|test|build|clippy|fmt\s+--check)|go\s+(test|vet|build)|cmake|make|ninja|pio\s+(run|check|test))\b",
    r"(?i)^(xelatex|pdflatex|lualatex|bibtex|biber|latexmk|typst\s+compile|pandoc)\b",
    r"(?i)^(arm-none-eabi-(gcc|g\+\+|as|ld|objcopy|objdump|size|nm))\b",
]

# Pure read-only pipeline filter allowlist (segments AFTER |)
# Explicitly excludes ForEach-Object (%), xargs, Out-File, Set-Content, tee, awk, sed, sh, python, etc.
DEFAULT_GREEN_PIPE_FILTERS: list[str] = [
    # PowerShell read-only formatting, sorting, selecting, counting, searching
    r"(?i)^(Select-Object|select|Sort-Object|sort|Format-Table|ft|Format-List|fl|Format-Wide|fw|Measure-Object|measure|Group-Object|group|Select-String|sls|Out-String|Out-Null|Get-Unique|ConvertTo-Json|Where-Object)\b",
    # POSIX / cross-platform read-only stream filters
    r"(?i)^(grep|rg|findstr|head|tail|wc|sort|uniq|cut|tr|jq|cat|nl|column)\b",
]

# Non-destructive stream redirections that never write to disk (outside quotes)
HARMLESS_REDIRECT_RE = re.compile(r"(?i)(?:^|(?<=\s))(?:2>\s*(?:\$null|/dev/null)|[12]>&[12])(?=$|\s|[;|&|])")

# Reject variable assignment or shell control flow at start of a segment
UNSAFE_SEGMENT_START_RE = re.compile(
    r"(?i)^(\$[A-Za-z_][A-Za-z0-9_]*\s*=|[A-Za-z_][A-Za-z0-9_]*=\S|(?:if|for|foreach|while|do|until|switch|case|try|catch|finally|function|filter|trap)\b)"
)


# ==============================================================================
# Configuration Loader
# ==============================================================================

def resolve_config_path(explicit_path: str | None = None) -> Path:
    if explicit_path:
        return Path(explicit_path).expanduser().resolve()
    env_path = os.environ.get("AGY_AUTO_GUARD_CONFIG", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_CONFIG_PATH


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = config_path or resolve_config_path()
    if path.is_file():
        try:
            user_cfg = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(user_cfg, dict):
                for key, val in user_cfg.items():
                    if key == "audit_log" and isinstance(val, dict):
                        cfg["audit_log"].update(val)
                    elif key in cfg:
                        cfg[key] = val
        except Exception:
            # Never crash on malformed user config; fall back safely to defaults
            pass

    # Sanitize decision fields against allowed protocol values
    for key, fallback in (
        ("green_decision", "auto_approve"),
        ("defer_decision", "allow"),
        ("red_decision", "deny"),
        ("sensitive_file_decision", "allow"),
    ):
        if cfg.get(key) not in VALID_DECISIONS:
            cfg[key] = fallback

    cfg["allow_safe_chaining"] = bool(cfg.get("allow_safe_chaining", True))
    try:
        cfg["max_chain_segments"] = max(1, int(cfg.get("max_chain_segments", 12)))
    except Exception:
        cfg["max_chain_segments"] = 12
    return cfg


# ==============================================================================
# Quote-Aware Lexer & Safe Chaining Parser
# ==============================================================================

def strip_harmless_redirects_outside_quotes(cmd: str) -> str:
    """Remove harmless stream redirects (2>$null, 2>/dev/null, 2>&1, 1>&2) outside quotes."""
    parts: list[str] = []
    n = len(cmd)
    i = 0
    buf: list[str] = []

    def flush_unquoted() -> None:
        if buf:
            text = "".join(buf)
            parts.append(HARMLESS_REDIRECT_RE.sub(" ", text))
            buf.clear()

    while i < n:
        ch = cmd[i]
        if ch == "'":
            flush_unquoted()
            start = i
            i += 1
            while i < n:
                if cmd[i] == "'":
                    if i + 1 < n and cmd[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            parts.append(cmd[start:i])
        elif ch == '"':
            flush_unquoted()
            start = i
            i += 1
            while i < n:
                if cmd[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if cmd[i] == '"':
                    i += 1
                    break
                i += 1
            parts.append(cmd[start:i])
        else:
            buf.append(ch)
            i += 1

    flush_unquoted()
    return "".join(parts)


def parse_safe_pipelines(cmd: str) -> tuple[list[list[str]] | None, str | None]:
    """
    Quote-aware structural parser that splits a shell command into:
        [[cmd_seg, pipe_filter_1, ...], [next_stmt_cmd_seg, ...], ...]

    Returns (pipelines, error_reason). If any unsafe shell construct is detected
    (subshells $(...), backticks, scriptblocks {...}, real file redirects >/<,
    here-strings, unclosed quotes, empty pipeline segments), returns (None, reason).
    """
    n = len(cmd)
    i = 0
    in_single = False
    in_double = False

    pipelines: list[list[str]] = []
    current_pipe: list[str] = []
    buf: list[str] = []

    def finish_segment() -> str:
        seg = "".join(buf).strip()
        buf.clear()
        return seg

    while i < n:
        ch = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""

        if in_single:
            buf.append(ch)
            if ch == "'":
                if nxt == "'":
                    # PowerShell escaped single quote inside single-quoted string
                    buf.append(nxt)
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            # Command substitution can execute even INSIDE double quotes in Bash & PowerShell!
            if ch == "$" and nxt == "(":
                return None, "Command substitution $(...) inside double quotes deferred to active mode"
            if ch == "`":
                return None, "Backtick inside double quotes deferred to active mode"
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(nxt)
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue

        # --- Outside quotes ---
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        # Reject PowerShell here-strings (@' / @")
        if ch == "@" and nxt in ("'", '"'):
            return None, "Here-string block deferred to active mode"

        # Reject command substitution, subshell, process substitution, backticks, scriptblocks
        if ch == "$" and nxt == "(":
            return None, "Command substitution $(...) deferred to active mode"
        if ch == "`":
            return None, "Backtick / escape operator deferred to active mode"
        if ch in ("{", "}"):
            return None, "Scriptblock { ... } deferred to active mode"
        if ch in ("(", ")"):
            return None, "Subshell / grouping (...) deferred to active mode"

        # Reject any remaining file/stream redirection (< or >) after harmless ones were stripped
        if ch in (">", "<"):
            return None, "File redirection (> / <) deferred to active mode"

        # Comment line (# at start of line/segment)
        if ch == "#" and not "".join(buf).strip():
            while i < n and cmd[i] not in ("\r", "\n"):
                i += 1
            continue

        # Statement separators: newline, ;, &&, ||
        if ch in ("\r", "\n", ";") or (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
            seg = finish_segment()
            if seg:
                current_pipe.append(seg)
            elif current_pipe:
                return None, "Malformed empty pipeline segment deferred to active mode"
            if current_pipe:
                pipelines.append(current_pipe)
                current_pipe = []
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
                i += 2
            else:
                i += 1
            continue

        # Background operator or PowerShell call operator (&)
        if ch == "&":
            return None, "Call/background operator (&) deferred to active mode"

        # Pipeline operator (single |)
        if ch == "|":
            seg = finish_segment()
            if not seg:
                return None, "Malformed empty pipeline segment deferred to active mode"
            current_pipe.append(seg)
            i += 1
            continue

        buf.append(ch)
        i += 1

    if in_single or in_double:
        return None, "Unclosed quote in command deferred to active mode"

    seg = finish_segment()
    if seg:
        current_pipe.append(seg)
    elif current_pipe:
        return None, "Trailing pipe operator deferred to active mode"

    if current_pipe:
        pipelines.append(current_pipe)

    if not pipelines:
        return None, "Empty command deferred to active mode"

    return pipelines, None


# ==============================================================================
# Path & Logging Utilities
# ==============================================================================

def norm_path(p: str, base_cwd: str | None = None) -> str:
    expanded = os.path.expanduser(p.strip().strip('"').strip("'"))
    if base_cwd and not os.path.isabs(expanded):
        expanded = os.path.join(base_cwd, expanded)
    return os.path.normcase(os.path.realpath(os.path.abspath(expanded)))


def is_under_dir(target: str, base_dir: str, base_cwd: str | None = None) -> bool:
    try:
        t = norm_path(target, base_cwd)
        b = norm_path(base_dir)
        return os.path.commonpath([t, b]) == b
    except Exception:
        return False


def get_forbidden_prefixes(cfg: dict[str, Any], config_path: Path | None = None) -> list[str]:
    prefixes: list[str] = []
    if os.name == "nt":
        prefixes.extend(WINDOWS_FORBIDDEN_PATHS)
    else:
        prefixes.extend(POSIX_FORBIDDEN_PATHS)

    home = Path.home()
    for suffix in CREDENTIAL_DIR_SUFFIXES:
        prefixes.append(str(home / suffix))

    if cfg.get("self_protect", True):
        prefixes.append(str(GLOBAL_HOOKS_JSON_PATH))
        prefixes.append(str(SCRIPT_DIR))
        if config_path:
            prefixes.append(str(config_path))

    for extra in cfg.get("extra_forbidden_path_prefixes") or []:
        if isinstance(extra, str) and extra.strip():
            prefixes.append(extra.strip())
    return prefixes


def is_forbidden_path(
    target: str,
    cfg: dict[str, Any],
    base_cwd: str | None = None,
    config_path: Path | None = None,
) -> bool:
    t = norm_path(target, base_cwd)
    for prefix in get_forbidden_prefixes(cfg, config_path):
        p = norm_path(prefix)
        try:
            if t == p or os.path.commonpath([t, p]) == p:
                return True
        except ValueError:
            continue
    return False


def get_allowed_roots(payload: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    roots: list[str] = []
    for wp in payload.get("workspacePaths") or []:
        if isinstance(wp, str) and wp.strip():
            roots.append(wp)
    for key in ("artifactDirectoryPath", "cwd"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            roots.append(val)
    for extra in cfg.get("extra_safe_write_dirs") or []:
        if isinstance(extra, str) and extra.strip():
            roots.append(extra.strip())
    return roots


def extract_target_path(args: dict[str, Any]) -> str:
    for key in ("Path", "path", "TargetFile", "targetFile", "file_path", "filePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def extract_command(args: dict[str, Any]) -> str:
    for key in ("CommandLine", "commandLine", "command", "Command"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def has_out_of_workspace_path(cmd: str, allowed_roots: list[str]) -> bool:
    # 1. Parent directory traversal (..)
    if re.search(r"(^|[\s'\"\\/])\.\.($|[\s'\"\\/])", cmd):
        return True
    # 2. Home shortcut (~), env vars, UNC shares, bare Windows drive letters
    if re.search(r"(^|[\s'\"])~($|[\s'\"\\/])", cmd):
        return True
    if re.search(r"(?i)(\$env:|\$home\b|%[A-Za-z_][A-Za-z0-9_]*%)", cmd):
        return True
    if re.search(r"(^|[\s'\"])\\\\[^\s'\"]+", cmd):
        return True
    if re.search(r"(^|[\s'\"])[A-Za-z]:($|[\s'\"])", cmd):
        return True
    # 3. Windows absolute paths (quoted or unquoted)
    win_path_rx = r"""(?:"([A-Za-z]:[\\/][^"]*)"|'([A-Za-z]:[\\/][^']*)'|([A-Za-z]:[\\/][^\s'"|;&<>]*))"""
    for m in re.finditer(win_path_rx, cmd):
        candidate = m.group(1) or m.group(2) or m.group(3)
        if candidate and not any(is_under_dir(candidate, root) for root in allowed_roots):
            return True
    # 4. POSIX absolute paths (only checked on POSIX hosts to avoid false positives on Windows /flags)
    if os.name != "nt":
        posix_path_rx = r"""(?:^|[\s=])(?:"(/[^"]*)"|'(/[^']*)'|(/[^\s'"|;&<>]+))"""
        for m in re.finditer(posix_path_rx, cmd):
            candidate = m.group(1) or m.group(2) or m.group(3)
            if candidate and not any(is_under_dir(candidate, root) for root in allowed_roots):
                return True
    return False


def write_log(cfg: dict[str, Any], decision: str, tool_name: str, summary: str, reason: str) -> None:
    log_cfg = cfg.get("audit_log") or {}
    if not log_cfg.get("enabled", True):
        return
    try:
        raw_path = str(log_cfg.get("path") or "").strip()
        log_path = Path(raw_path).expanduser() if raw_path else DEFAULT_LOG_PATH
        log_path.parent.mkdir(parents=True, exist_ok=True)

        max_bytes = int(log_cfg.get("max_bytes") or 0)
        if max_bytes > 0 and log_path.exists() and log_path.stat().st_size >= max_bytes:
            backup = log_path.with_suffix(log_path.suffix + ".1")
            try:
                if backup.exists():
                    backup.unlink()
                log_path.replace(backup)
            except Exception:
                pass

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_summary = summary.replace("\r", " ").replace("\n", " ")[:200]
        line = f"[{ts}] {decision:<12} | {tool_name:<12} | {safe_summary} | {reason}\n"
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


# ==============================================================================
# Core Evaluation Engine
# ==============================================================================

def _compile_extra_patterns(entries: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not isinstance(entries, list):
        return out
    for item in entries:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            pat, reason = str(item[0]), str(item[1])
            if pat:
                out.append((pat, reason))
    return out


def _compile_regex_list(defaults: list[str], extras: Any) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = [re.compile(raw) for raw in defaults]
    if isinstance(extras, list):
        for extra in extras:
            if isinstance(extra, str) and extra.strip():
                try:
                    compiled.append(re.compile(extra.strip()))
                except re.error:
                    continue
    return compiled


def evaluate_file_tool(
    args: dict[str, Any],
    payload: dict[str, Any],
    cfg: dict[str, Any],
    config_path: Path | None = None,
) -> tuple[str, str]:
    green = cfg["green_decision"]
    defer = cfg["defer_decision"]
    red = cfg["red_decision"]
    sensitive = cfg["sensitive_file_decision"]

    target = extract_target_path(args)
    if not target:
        return defer, "Target file path unavailable; deferred to active mode"

    base_cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None

    if is_forbidden_path(target, cfg, base_cwd, config_path):
        prefix = "Blocked: " if red == "deny" else "Protected path deferred to active mode: "
        return red, f"{prefix}target is in a system or guard-protected directory ({target})"

    filename = os.path.basename(target).lower()
    if filename in SENSITIVE_FILENAMES or filename.endswith(SENSITIVE_EXTENSIONS):
        return sensitive, f"Sensitive credential/key file ({filename})"

    allowed_roots = get_allowed_roots(payload, cfg)
    if any(is_under_dir(target, root, base_cwd) for root in allowed_roots):
        return green, "Safe file edit within workspace; auto-approved"

    return defer, f"Target path is outside workspace ({target}); deferred to active mode"


def evaluate_command_tool(
    args: dict[str, Any],
    payload: dict[str, Any],
    cfg: dict[str, Any],
) -> tuple[str, str]:
    green = cfg["green_decision"]
    defer = cfg["defer_decision"]
    red = cfg["red_decision"]

    cmd = extract_command(args)
    if not cmd:
        return defer, "Empty or unrecognized command; deferred to active mode"

    # 1. Red-light rules on raw command (including self-protection)
    red_rules = list(RED_CMD_PATTERNS)
    if cfg.get("self_protect", True):
        red_rules.extend(SELF_PROTECT_CMD_PATTERNS)
        dir_name_rx = re.escape(SCRIPT_DIR.name)
        full_dir_rx = re.escape(str(SCRIPT_DIR))
        red_rules.append(
            (
                rf"(?i)({full_dir_rx}|[\\/]{dir_name_rx}(?:[\\/]|[\s'\"]|$))",
                "Modifying guard script directory via shell command is blocked by self-protection",
            )
        )
    red_rules.extend(_compile_extra_patterns(cfg.get("extra_red_cmd_patterns")))

    for pattern, reason in red_rules:
        try:
            if re.search(pattern, cmd):
                prefix = "Blocked: " if red == "deny" else "High-risk command deferred to active mode: "
                return red, f"{prefix}{reason}"
        except re.error:
            continue

    # Strip harmless non-file redirects (2>$null, 2>/dev/null, 2>&1, 1>&2) outside quotes
    sanitized_cmd = strip_harmless_redirects_outside_quotes(cmd)

    if SYSTEM_PATH_RE.search(sanitized_cmd):
        if WRITE_OR_DELETE_HINT_RE.search(sanitized_cmd):
            prefix = "Blocked: " if red == "deny" else "System path write/delete deferred to active mode: "
            return red, f"{prefix}write/delete/move targeting system directory"
        return defer, "Command references a sensitive system path; deferred to active mode"

    # 2. Yellow-light command patterns (mutating / package / inline scripts)
    yellow_rules = list(YELLOW_CMD_PATTERNS)
    yellow_rules.extend(_compile_extra_patterns(cfg.get("extra_yellow_cmd_patterns")))
    for pattern, reason in yellow_rules:
        try:
            if re.search(pattern, sanitized_cmd):
                return defer, reason
        except re.error:
            continue

    allowed_roots = get_allowed_roots(payload, cfg)
    if has_out_of_workspace_path(sanitized_cmd, allowed_roots):
        return defer, "Command references path outside workspace or parent traversal; deferred to active mode"

    # 3. Structural quote-aware parsing & per-segment validation
    pipelines, parse_err = parse_safe_pipelines(sanitized_cmd)
    if parse_err or not pipelines:
        return defer, parse_err or "Command structure deferred to active mode"

    total_segments = sum(len(pipe) for pipe in pipelines)
    allow_chaining = bool(cfg.get("allow_safe_chaining", True))
    max_segments = int(cfg.get("max_chain_segments", 12))

    if not allow_chaining and total_segments > 1:
        return defer, "Chained/piped command deferred (allow_safe_chaining is false)"

    if total_segments > max_segments:
        return defer, f"Command exceeds max_chain_segments ({total_segments} > {max_segments}); deferred to active mode"

    green_cmd_rxs = _compile_regex_list(DEFAULT_GREEN_CMD_REGEXES, cfg.get("extra_green_cmd_regexes"))
    green_pipe_rxs = _compile_regex_list(DEFAULT_GREEN_PIPE_FILTERS, cfg.get("extra_green_pipe_filters"))

    for pipe in pipelines:
        # First segment of each statement must be a green command
        head_seg = pipe[0].strip()
        if UNSAFE_SEGMENT_START_RE.search(head_seg):
            return defer, "Variable assignment or control flow deferred to active mode"
        if not any(rx.search(head_seg) for rx in green_cmd_rxs):
            return defer, "Command segment not in green allowlist; deferred to active mode"

        # Every subsequent segment after | must be a pure read-only pipe filter
        for filter_seg in pipe[1:]:
            f_seg = filter_seg.strip()
            if UNSAFE_SEGMENT_START_RE.search(f_seg):
                return defer, "Unsafe pipeline filter deferred to active mode"
            if not any(rx.search(f_seg) for rx in green_pipe_rxs):
                return defer, "Pipeline filter not in read-only allowlist; deferred to active mode"

    if total_segments == 1:
        return green, "Safe read-only/build/test command within workspace; auto-approved"
    return green, f"All {total_segments} chained/piped segments verified safe; auto-approved"


def evaluate_payload(
    payload: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    config_path: Path | None = None,
) -> tuple[str, str, str, str]:
    """Return (decision, reason, tool_name, summary)."""
    active_cfg = cfg if cfg is not None else load_config(config_path)
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "").lower()
    args = tool_call.get("args") or {}

    if tool_name in (
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    ):
        decision, reason = evaluate_file_tool(args, payload, active_cfg, config_path)
        summary = extract_target_path(args)
    elif tool_name == "run_command":
        decision, reason = evaluate_command_tool(args, payload, active_cfg)
        summary = extract_command(args)
    else:
        decision = active_cfg["defer_decision"]
        reason = f"Unmanaged tool ({tool_name}); deferred to active mode"
        summary = tool_name

    return decision, reason, tool_name, summary


# ==============================================================================
# Entrypoint
# ==============================================================================

def main() -> None:
    # Ensure strict UTF-8 I/O on Windows (prevents CP936/GBK protojson decode errors)
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    config_path = resolve_config_path()
    cfg = load_config(config_path)

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        decision, reason, tool_name, summary = evaluate_payload(payload, cfg, config_path)
        write_log(cfg, decision, tool_name, summary, reason)
        sys.stdout.write(json.dumps({"decision": decision, "reason": reason}, ensure_ascii=True))
        sys.stdout.flush()
    except Exception as exc:
        fallback = cfg.get("defer_decision", "allow")
        write_log(cfg, fallback, "error", "", f"Hook exception: {exc}")
        sys.stdout.write(
            json.dumps(
                {"decision": fallback, "reason": f"Guard exception; deferred to active mode: {exc}"},
                ensure_ascii=True,
            )
        )
        sys.stdout.flush()


if __name__ == "__main__":
    main()
