<div align="center">

<img src="./assets/banner.svg" alt="Antigravity Auto Guard Banner" width="100%"/>

<p>
  <a href="https://github.com/Lumen-Cici/antigravity-auto-guard/actions/workflows/ci.yml"><img src="https://github.com/Lumen-Cici/antigravity-auto-guard/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+"/></a>
  <img src="https://img.shields.io/badge/Dependencies-Zero-10B981" alt="Zero Dependencies"/>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-64748B" alt="Cross-Platform"/>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B" alt="MIT License"/></a>
  <a href="https://github.com/Lumen-Cici/antigravity-auto-guard/stargazers"><img src="https://img.shields.io/github/stars/Lumen-Cici/antigravity-auto-guard?style=flat&color=38BDF8" alt="GitHub Stars"/></a>
</p>

<p>
  <b>English</b> · <a href="./README.md">简体中文</a> · <a href="./CHANGELOG.md">Changelog</a> · <a href="./CONTRIBUTING.md">Contributing</a>
</p>

</div>

A **mode-aware `PreToolUse` safety hook** for **Google Antigravity** that brings a customizable, three-tier **Auto-like approval workflow** to `Request Review` mode **without breaking `Turbo` mode**.

- In **`Request Review`** mode → **Simulated Auto**: workspace file edits, read-only queries, Git inspection, common build/test commands, and verified read-only pipelines/multi-line chains run automatically; mutating, risky, or unknown actions prompt for approval.
- In **`Turbo`** mode → **Native Turbo**: yellow-light and unknown actions pass straight through with zero interrupting popups.

---

## How It Works

If a `PreToolUse` hook returns `"ask"` or `"force_ask"`, hook precedence overrides Antigravity's `Turbo` preset and forces confirmation prompts even when `Turbo` is active.

`antigravity-auto-guard` maps each risk tier to the right native protocol decision:

| Risk Tier | Hook Decision | In `Request Review` | In `Turbo` |
| :--- | :--- | :--- | :--- |
| **Green** (workspace edits, allowlisted read-only/build/test commands, verified read-only pipelines & multi-line chains) | `"auto_approve"` | **Auto-runs** (skips prompt) | **Auto-runs** |
| **Yellow & Unknown** (deletes/moves, mutating Git, package installs, real file redirects `>`, subshells `$(...)`, `{...}` scriptblocks, inline scripts, out-of-workspace paths) | `"allow"` (defer) | **Prompts** (native Request Review) | **Auto-runs** (native Turbo) |
| **Workspace Secrets** (`.env`, `.pem`, `.key`, `id_rsa`) | `"allow"` (configurable to `"force_ask"`) | Default workspace policy | **Auto-runs** |
| **Red** (system dirs, registry, disk format, `rm -rf /`, `git reset --hard`, guard self-protection) | `"deny"` (configurable to `"allow"`) | **Hard-blocked** | **Hard-blocked** (safety floor) |

---

## Features

- **Zero dependencies**: Pure Python 3.9+ standard library; millisecond startup overhead.
- **Quote-aware safe chaining (v1.1+)**:
  - Quoted `|` and `;` (e.g., `Select-String -Pattern "def a|def b"`) are never misclassified as pipes or separators.
  - Multi-line commands, `;`, `&&`, and read-only pipelines (e.g., `Get-ChildItem | Select-Object | Sort-Object | Format-Table`, `git log | head -n 20`) are validated segment-by-segment and auto-approved only when **every** segment is allowlisted.
  - Harmless non-file stream redirects (`2>$null`, `2>/dev/null`, `2>&1`) are stripped automatically, while real file writes (`>` / `>>`), command substitutions (`$(...)` and backticks, even inside double quotes), and `{...}` scriptblocks stay deferred.
- **Three strictness profiles (`--profile`)**: Pick `strict`, `balanced` (default), or `relaxed` at install time.
- **Cross-platform**: Built-in Windows (PowerShell/CMD/registry/system paths) and macOS/Linux (POSIX system dirs, `dd`, `mkfs`, `curl | sh`, etc.) guardrails.
- **Safe installer**: Merges into `~/.gemini/config/hooks.json` (or `<workspace>/.agents/hooks.json`) with automatic timestamped backups (`hooks.json.bak.*`), preserving existing hooks and warning on conflicting `PreToolUse` hooks.
- **External `config.json` & live reload**: Customize rules without touching Python code; edits apply immediately with no restart required.
- **Built-in dry-run simulator**: Test any command or file path with `python install.py check`.
- **Windows UTF-8 safety & log rotation**: Enforces UTF-8 stdin/stdout (preventing Windows CP936/GBK `protojson` errors) and rotates `audit.log` at 2 MiB by default.

---

## Quick Start

### Prerequisites

- Python **3.9+** (Windows / macOS / Linux)
- Google Antigravity with `PreToolUse` hook support

### 1. Clone & Install

```bash
git clone https://github.com/Lumen-Cici/antigravity-auto-guard.git
cd antigravity-auto-guard

# Install globally with the default balanced profile (~/.gemini/config/hooks.json)
python install.py install
```

Install for a **single workspace** only (`<workspace>/.agents/hooks.json`):

```bash
python install.py install --scope workspace --workspace /path/to/project
```

Preview planned changes without modifying disk:

```bash
python install.py install --dry-run
```

### 2. Strictness Profiles (`--profile`)

| Profile | Command | `allow_safe_chaining` | `max_chain_segments` | `red_decision` | `sensitive_file_decision` | Best For |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`strict`** | `python install.py install --profile strict --overwrite-config` | `false` | `1` | `"deny"` | `"force_ask"` | Maximum caution / single commands only |
| **`balanced`** *(default)* | `python install.py install --profile balanced --overwrite-config` | `true` | `12` | `"deny"` | `"allow"` | Daily development (recommended) |
| **`relaxed`** | `python install.py install --profile relaxed --overwrite-config` | `true` | `20` | `"allow"` | `"allow"` | 100% unblocked Turbo mode |

### 3. Inspect, Simulate & Uninstall

```bash
# Check installation status, active config, and audit log entry count
python install.py status

# Simulate commands and file paths offline
python install.py check --cmd "git status"
python install.py check --cmd "ls -la | grep README | wc -l"
python install.py check --cmd "git status; rm temp.txt"
python install.py check --cmd "git reset --hard HEAD~1"
python install.py check --file "./README.md"
python install.py check --file "../outside.txt"

# Uninstall (add --purge to also delete the installed directory)
python install.py uninstall
python install.py uninstall --purge
```

---

## Verification Walkthrough

No Antigravity restart is required after installation:

1. **In `Request Review` mode**:
   - Run `git status` or `ls -la | head -n 10` → auto-approves with **no prompt**.
   - Run `git status; rm nonexistent.txt` or `echo hi > out.txt` → **prompts for approval**.
2. **Switch to `Turbo` mode**:
   - Run mutating/chained/inline commands → **runs immediately with no prompt**.
3. **Audit trail**:
   - Inspect `~/.gemini/antigravity/auto-guard/audit.log` to review every decision (`auto_approve`, `allow`, `deny`) and its matched reason.

---

## Configuration (`config.json`)

After installation, edit `~/.gemini/antigravity/auto-guard/config.json` (or `<workspace>/.agents/auto-guard/config.json`). Changes take effect on the very next tool call. You can also point to a custom file via `AGY_AUTO_GUARD_CONFIG`.

See [config.example.json](./config.example.json) for the full template:

| Key | Default | Description |
| :--- | :--- | :--- |
| `green_decision` | `"auto_approve"` | Decision for allowlisted safe actions (skips prompts in `Request Review`). |
| `defer_decision` | `"allow"` | Decision for yellow-light & unknown actions (defers to active preset: prompts in `Request Review`, runs in `Turbo`). |
| `red_decision` | `"deny"` | Decision for catastrophic rules. Set to `"allow"` for 100% unblocked `Turbo`. |
| `sensitive_file_decision` | `"allow"` | Decision for workspace `.env`/`.pem`/`.key` files. Set to `"force_ask"` to always prompt. |
| `self_protect` | `true` | Prevents the agent from tampering with `hooks.json`, `guard.py`, or `config.json`. |
| `allow_safe_chaining` | `true` | Enables quote-aware multi-line/chain/read-only-pipe validation. |
| `max_chain_segments` | `12` | Max total segments allowed in a chained/piped command before deferring. |
| `extra_safe_write_dirs` | `[]` | Additional directories treated as safe workspace write roots. |
| `extra_forbidden_path_prefixes` | `[]` | Additional red-light protected path prefixes. |
| `extra_green_cmd_regexes` | `[]` | Extra green-light command regexes. |
| `extra_green_pipe_filters` | `[]` | Extra read-only pipe filter regexes (after `\|`). |
| `extra_yellow_cmd_patterns` | `[]` | Extra yellow-light rules as `[["<regex>", "<reason>"], ...]`. |
| `extra_red_cmd_patterns` | `[]` | Extra red-light rules as `[["<regex>", "<reason>"], ...]`. |
| `audit_log` | `enabled: true` | Audit log toggle, optional custom `path`, and `max_bytes` rotation threshold (default 2 MiB). |

---

## Manual Setup (Without `install.py`)

Copy `guard.py` and `config.example.json` (renamed to `config.json`) to a stable folder, then register it in `~/.gemini/config/hooks.json` (or `<workspace>/.agents/hooks.json`):

```json
{
  "antigravity-auto-guard": {
    "enabled": true,
    "PreToolUse": [
      {
        "matcher": "run_command|write_file|edit_file",
        "hooks": [
          {
            "type": "command",
            "command": "\"/path/to/python3\" \"/path/to/auto-guard/guard.py\"",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

---

## FAQ & Troubleshooting

- **Still seeing prompts in `Turbo` mode?** Check `~/.gemini/config/hooks.json` and `.agents/hooks.json` for older `PreToolUse` hooks that return `"ask"` or `"force_ask"`, and verify `defer_decision` is `"allow"`.
- **Why can't red-light rules check `if mode == "turbo"`?** Antigravity's `PreToolUse` stdin payload does not include the active permission preset (`Request Review` vs `Turbo`). Returning `"allow"` is the native mechanism that delegates back to the active preset. Use `--profile relaxed` (or `"red_decision": "allow"`) if you want zero hook blocks in `Turbo`.
- **Agent blocked from editing `config.json`?** That is `self_protect: true` working as intended. Edit `config.json` or run `install.py` from your own terminal/editor.
- **Upgrading without losing customizations**: Re-running `python install.py install` updates `guard.py` while preserving your existing `config.json` unless `--overwrite-config` is passed.

---

## Tests

```bash
python -m unittest discover -s tests -v
```

---

## Related Projects

- [**Academic Paper Studio**](https://github.com/Lumen-Cici/academic-paper-studio) — Google Antigravity plugin & zero-dep CLI toolkit for academic theses & lab reports (three-line tables, De-AI prose auditing, OMML formula verification, and lossless WPS PDF math repair).

---

## License

[MIT](./LICENSE) — If this saved you from approval-prompt fatigue, consider giving it a ⭐!
