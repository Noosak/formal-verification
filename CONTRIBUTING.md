# Contributing & Update Discipline (`formal-verification`)

Keep every verification helper deterministic, portable, fail-closed, and free of project or OS assumptions:

1. **Executable Enforcement First**:
   - Encode mechanically checkable audit, SMT, TLC, and sanitization invariants directly into `scripts/z3_mcp_server.py`, `scripts/preflight_sanitize.py`, `skills/arch-boundary-audit/scripts/{run_tlc,collect_tlc_results,render_audit_report}.py`, and `tests/test_formal_verification.py`.
2. **`1:1` SSOT & Anti-Bloat Ceilings**:
   - Maintain canonical audit schemas and fidelity templates once in `skills/arch-boundary-audit/references/audit-templates.md`.
   - Keep every `.md` line under `600` chars, every `.py` file under `800` lines, and strict LF (`\n`) line endings on all text files and shell scripts.
3. **Zero Production Exemptions & Zero Coupling**:
   - Keep `DEFAULT_ALLOW_PATHS` in `scripts/preflight_sanitize.py` strictly limited to `{"examples/minimal-fail-bundle.json"}` (never exempt production scripts or test suites).
   - Never introduce project identifiers, local machine paths, LAN IPs, credentials, or OS/shell wrapper assumptions.
4. **Fail-Closed Verification Gate & Pre-Commit Hook**:
   - Enable the tracked hook once after cloning:
     `python3 scripts/verify_plugin.py --install-hooks`
   - Before committing or pushing, `python3 scripts/verify_plugin.py` must run cleanly with the Z3 plugin virtualenv (`FV_REQUIRE_Z3_MCP=1`, `0` skipped tests), pass the golden fixture HTML render (`--reject-abs-paths`), and pass `scripts/preflight_sanitize.py --check-skill-decoupling` (`0 findings`).
