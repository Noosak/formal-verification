# Formal Verification & Tri-Pillar Audit Plugin

A portable AI coding agent plugin (Agent Skills / Antigravity compatible) providing:

1. **Local Z3 SMT-LIB2 MCP Server (`z3_smt`)**: `z3_info`, `check_smt2`, `prove_property` (with automatic anti-vacuity SAT witness output), and `prove_batch`.
2. **Skills**:
   - `arch-boundary-audit`: Tri-pillar architectural boundary audit (Structural DAG + Z3 SMT + TLA+/TLC with paired `*_Buggy.cfg` mutation falsification, Modeling Fidelity Gate, source-anchor drift checker, path-sanitization gate, and zero-dependency interactive HTML report generator).
   - `formal-verification`: Proof routing and anti-vacuity hygiene methodology.
   - `smt-proof-z3`: Practical Z3 `QF_BV` / `QF_LIA` / `QF_AUFBV` theorem templates.
   - `protocol-model-checking`: TLA+/TLC, Rust `loom`/`proptest`/`kani`, and C `cbmc` workflows.
3. **Zero-Dependency Audit Tooling** (`skills/arch-boundary-audit/scripts/`):
   - `run_tlc.py`: Cross-platform SANY + TLC (`-coverage 1`) + parallel `*_Buggy.cfg` runner (works directly with Java + `tla2tools.jar` or `tlc` in `PATH`, no OS shell wrappers required) emitting `tla_models[]` JSON directly.
   - `collect_tlc_results.py`: Parses existing SANY/TLC logs into structured `tla_models[]` JSON fragments.
   - `render_audit_report.py`: Validates `audit-bundle.json`, verifies source anchors (`--repo-root`), blocks leaked absolute local paths (`--reject-abs-paths`), parses TLC invariant/liveness/deadlock traces, and renders a single-file interactive HTML review report.

## Quick Setup (Cross-Platform: macOS / Linux / Windows)

### 1. One-Command Z3 MCP Setup

```bash
python3 scripts/setup.py
```

This creates a plugin-local `.venv`, installs `z3-solver` and `mcp`, verifies the imports, and generates a working machine-local `mcp_config.json` automatically (no global `PATH` edits or `uv` required).

If you prefer a global tool install (`uv tool install .` or `pipx install .`), you can instead use `mcp_config.example.json` as `mcp_config.json` directly.

### 2. Optional: TLA+ / TLC Setup (No WSL or Shell Wrappers Required)

Install Java 11+ (OpenJDK / Temurin) and download `tla2tools.jar` to `~/.tla/tla2tools.jar` (or set `TLA2TOOLS_JAR`), then verify:

```bash
python3 scripts/setup.py --check-tla
```

### 3. Verify With the Bundled Golden Fixture

```bash
# Run SANY + TLC + _Buggy mutation check natively via Java + tla2tools.jar (or tlc in PATH):
python3 skills/arch-boundary-audit/scripts/run_tlc.py \
  --spec skills/arch-boundary-audit/examples/TokenLease.tla \
  --config skills/arch-boundary-audit/examples/TokenLease.cfg \
  --invariant TypeOK --invariant NoStaleRelease \
  --mutation "TokenLease_Buggy.cfg:EnableGuard = FALSE:NoStaleRelease"

# Render and validate the Golden Fixture HTML report:
python3 skills/arch-boundary-audit/scripts/render_audit_report.py \
  --input skills/arch-boundary-audit/examples/minimal-pass-bundle.json \
  --output ./minimal-pass.html \
  --repo-root skills/arch-boundary-audit \
  --reject-abs-paths
```

## Pre-Release Sanitization Check

Before publishing or sharing plugins or audit reports, run:

```bash
python3 scripts/preflight_sanitize.py --root . --check-skill-decoupling
```
