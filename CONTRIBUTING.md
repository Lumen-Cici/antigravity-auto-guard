# Contributing to Antigravity Auto Guard

Contributions are welcome! Before opening a pull request:

1. Keep `guard.py` and `install.py` **zero-dependency** (Python 3.9+ standard library only).
2. Add or update unit tests in `tests/test_guard.py` for any new allowlist rule, red-light guardrail, or parser edge case (especially anti-bypass tests!).
3. Run the full test suite locally and verify all tests pass:
   ```bash
   python -m unittest discover -s tests -v
   ```
4. Never commit personal paths, credentials, or local `config.json` / `audit.log` files.
