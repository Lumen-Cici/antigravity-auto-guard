#!/usr/bin/env python3
"""
Antigravity Auto Guard — Installer, Manager & Rule Simulator

Commands:
  python install.py install    [--scope global|workspace] [--red-decision deny|allow] ...
  python install.py uninstall  [--scope global|workspace] [--purge]
  python install.py status     [--scope global|workspace]
  python install.py check      (--cmd "..." | --file "...") [--workspace "..."] [--config "..."]

Zero third-party dependencies. Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent
SOURCE_GUARD_PATH = REPO_DIR / "guard.py"
DEFAULT_HOOK_NAME = "antigravity-auto-guard"
HOOK_MATCHER = "run_command|write_file|edit_file"

PROFILES: dict[str, dict[str, Any]] = {
    "strict": {
        "allow_safe_chaining": False,
        "max_chain_segments": 1,
        "red_decision": "deny",
        "sensitive_file_decision": "force_ask",
    },
    "balanced": {
        "allow_safe_chaining": True,
        "max_chain_segments": 12,
        "red_decision": "deny",
        "sensitive_file_decision": "allow",
    },
    "relaxed": {
        "allow_safe_chaining": True,
        "max_chain_segments": 20,
        "red_decision": "allow",
        "sensitive_file_decision": "allow",
    },
}

# Allow importing guard.py from the same repo directory
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

import guard  # noqa: E402


def format_command(python_exe: str, script_path: Path) -> str:
    """Format a shell command string safely for Windows cmd /c or POSIX sh -c."""
    args = [python_exe, str(script_path)]
    if os.name == "nt":
        return subprocess.list2cmdline(args)
    return " ".join(shlex.quote(a) for a in args)


def resolve_paths(
    scope: str,
    workspace: str | None = None,
    install_dir: str | None = None,
    hooks_json: str | None = None,
) -> tuple[Path, Path]:
    """Return (hooks_json_path, target_install_dir)."""
    if scope == "workspace":
        ws = Path(workspace).expanduser().resolve() if workspace else Path.cwd().resolve()
        default_hooks = ws / ".agents" / "hooks.json"
        default_dir = ws / ".agents" / "auto-guard"
    else:
        default_hooks = Path.home() / ".gemini" / "config" / "hooks.json"
        default_dir = Path.home() / ".gemini" / "antigravity" / "auto-guard"

    hooks_path = Path(hooks_json).expanduser().resolve() if hooks_json else default_hooks
    target_dir = Path(install_dir).expanduser().resolve() if install_dir else default_dir
    return hooks_path, target_dir


def backup_file(path: Path) -> Path | None:
    if not path.is_file():
        return None
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = path.with_name(f"{path.name}.bak.{ts}")
    shutil.copy2(path, backup_path)
    return backup_path


def read_hooks_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object at the top level.")
    return data


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(path)


def build_hook_entry(python_exe: str, installed_guard: Path, timeout: int = 5) -> dict[str, Any]:
    return {
        "enabled": True,
        "PreToolUse": [
            {
                "matcher": HOOK_MATCHER,
                "hooks": [
                    {
                        "type": "command",
                        "command": format_command(python_exe, installed_guard),
                        "timeout": timeout,
                    }
                ],
            }
        ],
    }


def cmd_install(args: argparse.Namespace) -> int:
    if not SOURCE_GUARD_PATH.is_file():
        print(f"[ERROR] Source guard.py not found at: {SOURCE_GUARD_PATH}", file=sys.stderr)
        return 1

    hooks_path, target_dir = resolve_paths(
        scope=args.scope,
        workspace=args.workspace,
        install_dir=args.install_dir,
        hooks_json=args.hooks_json,
    )
    installed_guard = target_dir / "guard.py"
    installed_config = target_dir / "config.json"
    python_exe = args.python or sys.executable

    new_config = json.loads(json.dumps(guard.DEFAULT_CONFIG))
    profile_values = PROFILES[args.profile]
    new_config.update(profile_values)
    if args.red_decision is not None:
        new_config["red_decision"] = args.red_decision
    if args.sensitive_decision is not None:
        new_config["sensitive_file_decision"] = args.sensitive_decision
    if args.no_self_protect:
        new_config["self_protect"] = False

    hook_entry = build_hook_entry(python_exe, installed_guard, timeout=args.timeout)

    if args.dry_run:
        print("=== DRY RUN (no files modified) ===")
        print(f"Scope        : {args.scope}")
        print(f"Install dir  : {target_dir}")
        print(f"Guard script : {installed_guard}")
        print(f"Config file  : {installed_config} (overwrite={args.overwrite_config})")
        print(f"hooks.json   : {hooks_path}")
        print(f"Hook name    : {args.hook_name}")
        print("Hook entry   :")
        print(json.dumps({args.hook_name: hook_entry}, indent=2, ensure_ascii=False))
        return 0

    # 1. Copy guard.py
    target_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SOURCE_GUARD_PATH, installed_guard)
    if os.name != "nt":
        try:
            installed_guard.chmod(0o755)
        except OSError:
            pass

    # 2. Write or preserve config.json
    if args.overwrite_config or not installed_config.is_file():
        write_json_atomic(installed_config, new_config)
        cfg_action = "written"
    else:
        cfg_action = "preserved existing"

    # 3. Merge into hooks.json with backup
    try:
        existing_hooks = read_hooks_json(hooks_path)
    except Exception as exc:
        print(f"[ERROR] Failed to parse existing {hooks_path}: {exc}", file=sys.stderr)
        return 1

    # Warn if another PreToolUse hook already exists (might conflict or force_ask in Turbo)
    other_pretool = [
        name
        for name, spec in existing_hooks.items()
        if name != args.hook_name
        and isinstance(spec, dict)
        and spec.get("enabled", True)
        and spec.get("PreToolUse")
    ]

    backup_path = backup_file(hooks_path)
    existing_hooks[args.hook_name] = hook_entry
    write_json_atomic(hooks_path, existing_hooks)

    print("Antigravity Auto Guard installed successfully!")
    print(f"  Guard script : {installed_guard}")
    print(f"  Config file  : {installed_config} ({cfg_action})")
    print(f"  hooks.json   : {hooks_path}")
    if backup_path:
        print(f"  Backup       : {backup_path}")
    print(f"  Profile      : {args.profile}")
    print(f"  Mode mapping : Request Review -> simulated Auto | Turbo -> native Turbo")
    print(
        f"  Chaining     : {new_config['allow_safe_chaining']} (max_segments={new_config['max_chain_segments']}) | "
        f"Red: {new_config['red_decision']} | Sensitive: {new_config['sensitive_file_decision']}"
    )

    if other_pretool:
        print(
            f"\n[WARN] Other enabled PreToolUse hook(s) detected in {hooks_path}: {', '.join(other_pretool)}\n"
            "       If an older hook returns 'ask' or 'force_ask', it will still interrupt Turbo mode.\n"
            "       Consider disabling or removing redundant PreToolUse hooks."
        )
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    hooks_path, target_dir = resolve_paths(
        scope=args.scope,
        workspace=args.workspace,
        install_dir=args.install_dir,
        hooks_json=args.hooks_json,
    )

    removed_hook = False
    if hooks_path.is_file():
        try:
            existing_hooks = read_hooks_json(hooks_path)
        except Exception as exc:
            print(f"[ERROR] Failed to parse {hooks_path}: {exc}", file=sys.stderr)
            return 1

        if args.hook_name in existing_hooks:
            backup_path = backup_file(hooks_path)
            del existing_hooks[args.hook_name]
            write_json_atomic(hooks_path, existing_hooks)
            removed_hook = True
            print(f"Removed hook '{args.hook_name}' from {hooks_path}")
            if backup_path:
                print(f"  Backup: {backup_path}")
        else:
            print(f"Hook '{args.hook_name}' not found in {hooks_path}")
    else:
        print(f"No hooks.json found at {hooks_path}")

    if args.purge and target_dir.exists():
        shutil.rmtree(target_dir)
        print(f"Purged directory: {target_dir}")
    elif target_dir.exists():
        print(f"Installed files kept at: {target_dir} (pass --purge to delete)")

    if not removed_hook and not args.purge:
        print("Nothing changed.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    hooks_path, target_dir = resolve_paths(
        scope=args.scope,
        workspace=args.workspace,
        install_dir=args.install_dir,
        hooks_json=args.hooks_json,
    )
    installed_guard = target_dir / "guard.py"
    installed_config = target_dir / "config.json"

    hook_registered = False
    hook_enabled = False
    if hooks_path.is_file():
        try:
            data = read_hooks_json(hooks_path)
            if args.hook_name in data and isinstance(data[args.hook_name], dict):
                hook_registered = True
                hook_enabled = bool(data[args.hook_name].get("enabled", True))
        except Exception as exc:
            print(f"[WARN] Could not parse {hooks_path}: {exc}")

    print(f"Antigravity Auto Guard v{guard.__version__}")
    print(f"  Scope           : {args.scope}")
    print(f"  hooks.json      : {hooks_path} ({'registered, enabled=' + str(hook_enabled) if hook_registered else 'not registered'})")
    print(f"  guard.py        : {installed_guard} ({'present' if installed_guard.is_file() else 'missing'})")
    print(f"  config.json     : {installed_config} ({'present' if installed_config.is_file() else 'using defaults'})")

    cfg = guard.load_config(installed_config)
    print(f"  green_decision  : {cfg['green_decision']}")
    print(f"  defer_decision  : {cfg['defer_decision']}")
    print(f"  red_decision    : {cfg['red_decision']}")
    print(f"  sensitive_file  : {cfg['sensitive_file_decision']}")
    print(f"  safe_chaining   : {cfg['allow_safe_chaining']} (max_segments={cfg['max_chain_segments']})")
    print(f"  self_protect    : {cfg['self_protect']}")

    log_cfg = cfg.get("audit_log") or {}
    raw_log = str(log_cfg.get("path") or "").strip()
    log_path = Path(raw_log).expanduser() if raw_log else (target_dir / "audit.log")
    if log_path.is_file():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        print(f"  audit_log       : {log_path} ({len(lines)} entries)")
    else:
        print(f"  audit_log       : {log_path} (not created yet)")
    return 0


def _describe_effective(decision: str, tool_name: str, is_in_workspace: bool = False) -> tuple[str, str]:
    """Explain effective outcome under Request Review vs Turbo."""
    if decision == "auto_approve":
        return ("AUTO-RUN (skip prompt)", "AUTO-RUN")
    if decision == "allow":
        if tool_name == "run_command":
            return ("PROMPT (Request Review asks)", "AUTO-RUN (native Turbo)")
        if is_in_workspace:
            return ("ALLOW (workspace default)", "AUTO-RUN (native Turbo)")
        return ("PROMPT (outside workspace)", "AUTO-RUN (native Turbo)")
    if decision in ("ask", "force_ask"):
        return ("PROMPT (forced)", "PROMPT (overrides Turbo!)")
    if decision == "deny":
        return ("BLOCKED (hard deny)", "BLOCKED (hard deny)")
    return (decision, decision)


def cmd_check(args: argparse.Namespace) -> int:
    if not args.cmd and not args.file:
        print("[ERROR] Provide either --cmd or --file to simulate.", file=sys.stderr)
        return 2

    ws = str(Path(args.workspace).expanduser().resolve()) if args.workspace else str(Path.cwd().resolve())
    cfg_path = Path(args.config).expanduser().resolve() if args.config else None
    cfg = guard.load_config(cfg_path) if cfg_path else guard.load_config()

    if args.cmd:
        payload = {
            "hookEventName": "PreToolUse",
            "cwd": ws,
            "workspacePaths": [ws],
            "toolCall": {
                "id": "dry_run_01",
                "name": "run_command",
                "args": {"CommandLine": args.cmd},
            },
        }
        in_ws = False
    else:
        payload = {
            "hookEventName": "PreToolUse",
            "cwd": ws,
            "workspacePaths": [ws],
            "toolCall": {
                "id": "dry_run_01",
                "name": args.file_tool,
                "args": {"Path": args.file},
            },
        }
        in_ws = guard.is_under_dir(args.file, ws, ws)

    decision, reason, tool_name, summary = guard.evaluate_payload(payload, cfg, cfg_path)
    rr_effect, turbo_effect = _describe_effective(decision, tool_name, in_ws)

    print(f"Tool           : {tool_name}")
    print(f"Target         : {summary}")
    print(f"Workspace      : {ws}")
    print(f"Hook decision  : {decision}")
    print(f"Reason         : {reason}")
    print(f"Request Review : {rr_effect}")
    print(f"Turbo mode     : {turbo_effect}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Install, manage, and test Antigravity Auto Guard (Request Review = simulated Auto, Turbo = native Turbo).",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # install
    p_inst = sub.add_parser("install", help="Install guard.py and register it in hooks.json")
    p_inst.add_argument("--scope", choices=("global", "workspace"), default="global", help="Install globally (~/.gemini/config/hooks.json) or per-workspace (.agents/hooks.json)")
    p_inst.add_argument("--workspace", help="Workspace root directory (used when --scope workspace)")
    p_inst.add_argument("--install-dir", help="Custom directory to store guard.py and config.json")
    p_inst.add_argument("--hooks-json", help="Custom hooks.json path (advanced/testing)")
    p_inst.add_argument("--hook-name", default=DEFAULT_HOOK_NAME, help=f"Hook key name in hooks.json (default: {DEFAULT_HOOK_NAME})")
    p_inst.add_argument(
        "--profile",
        choices=("strict", "balanced", "relaxed"),
        default="balanced",
        help="Preset strictness profile: strict (single cmd only), balanced (default, safe chaining + red deny), relaxed (safe chaining + Turbo zero-block)",
    )
    p_inst.add_argument("--red-decision", choices=("deny", "allow"), default=None, help="Override red-light decision (default from profile)")
    p_inst.add_argument("--sensitive-decision", choices=("allow", "force_ask"), default=None, help="Override workspace .env/.key/.pem decision (default from profile)")
    p_inst.add_argument("--no-self-protect", action="store_true", help="Disable anti-tamper self-protection for hooks.json and guard directory")
    p_inst.add_argument("--overwrite-config", action="store_true", help="Overwrite existing config.json instead of preserving it")
    p_inst.add_argument("--python", help="Explicit Python executable path for hooks.json")
    p_inst.add_argument("--timeout", type=int, default=5, help="Hook timeout in seconds (default: 5)")
    p_inst.add_argument("--dry-run", action="store_true", help="Show planned changes without modifying files")
    p_inst.set_defaults(func=cmd_install)

    # uninstall
    p_un = sub.add_parser("uninstall", help="Remove hook entry from hooks.json (and optionally purge files)")
    p_un.add_argument("--scope", choices=("global", "workspace"), default="global")
    p_un.add_argument("--workspace", help="Workspace root directory (used when --scope workspace)")
    p_un.add_argument("--install-dir", help="Custom installed guard directory")
    p_un.add_argument("--hooks-json", help="Custom hooks.json path")
    p_un.add_argument("--hook-name", default=DEFAULT_HOOK_NAME)
    p_un.add_argument("--purge", action="store_true", help="Also delete the installed guard directory")
    p_un.set_defaults(func=cmd_uninstall)

    # status
    p_st = sub.add_parser("status", help="Inspect installation status and active configuration")
    p_st.add_argument("--scope", choices=("global", "workspace"), default="global")
    p_st.add_argument("--workspace", help="Workspace root directory (used when --scope workspace)")
    p_st.add_argument("--install-dir", help="Custom installed guard directory")
    p_st.add_argument("--hooks-json", help="Custom hooks.json path")
    p_st.add_argument("--hook-name", default=DEFAULT_HOOK_NAME)
    p_st.set_defaults(func=cmd_status)

    # check (dry-run simulator)
    p_chk = sub.add_parser("check", help="Dry-run test a command or file path against current rules")
    p_chk.add_argument("--cmd", help="Shell command to simulate (run_command)")
    p_chk.add_argument("--file", help="Target file path to simulate (write_file/edit_file)")
    p_chk.add_argument("--file-tool", default="write_file", choices=("write_file", "edit_file"))
    p_chk.add_argument("--workspace", help="Simulated workspace root (defaults to current working directory)")
    p_chk.add_argument("--config", help="Optional path to a specific config.json")
    p_chk.set_defaults(func=cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
