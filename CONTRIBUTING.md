# Contributing (`formal-verification`)

1. Keep `skills/*/SKILL.md` concise, timeless pitfall cards with strict LF (`\n`).
2. Keep `DEFAULT_ALLOW_PATHS` in `scripts/preflight_sanitize.py` empty (`set()`).
3. Never commit local machine paths, credentials, LAN IPs, or OS/shell wrapper assumptions.
4. Keep `pyproject.toml` and `plugin.json` versions aligned.
5. Run `python3 scripts/verify_plugin.py` cleanly before committing (`FV_REQUIRE_Z3_MCP=1`, `0` skipped tests, `0` sanitization findings).
