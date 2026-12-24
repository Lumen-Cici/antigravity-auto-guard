# Changelog

All notable changes to **Antigravity Auto Guard** are documented in this file.

## [1.1.0] - 2026-12-24
### Added
- **Quote-aware safe chaining & read-only pipeline parser** (`guard.py`):
  - Correctly ignores `|` and `;` inside quoted strings (e.g. `Select-String -Pattern "a|b"`).
  - Auto-approves multi-line commands, `;`, `&&`, and read-only pipelines when every atomic segment matches allowlists.
  - Strips harmless non-file stream redirects (`2>$null`, `2>/dev/null`, `2>&1`, `1>&2`) while blocking real file redirects (`>`, `>>`).
  - Strictly defers command substitution (`$(...)` and backticks even inside double quotes), `{...}` scriptblocks, variable assignments, and unclosed quotes.
- **Three strictness profiles** in `install.py`: `--profile strict|balanced|relaxed`.
- **New `config.json` switches**: `allow_safe_chaining`, `max_chain_segments`, `extra_green_pipe_filters`.
- **Cross-platform GitHub Actions CI** testing Windows, macOS, and Linux on Python 3.9 & 3.12.

## [1.0.0] - 2026-12-24
### Added
- Initial public release with mode-aware `PreToolUse` decisions (`auto_approve` / `allow` / `deny`).
- Cross-platform installer/uninstaller/status/simulator CLI (`install.py`) with automatic `hooks.json` backups.
- External `config.json`, UTF-8 Windows compatibility, self-protection, and 2 MiB audit log rotation.
