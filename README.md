# Formal Verification Plugin

A portable AI coding agent plugin providing:

1. **Local Z3 SMT-LIB2 MCP Server (`z3_smt`)**: `z3_info`, `check_smt2`, `prove_property` (with automatic anti-vacuity SAT witness checks), and `prove_batch`.
2. **Short Domain Pitfall Cards (`skills/*/SKILL.md`)**:
   - `formal-verification`: Proof routing and anti-vacuity hygiene.
   - `arch-boundary-audit`: Structural DAG, source-anchored Z3 bounds, and TLA+/TLC `_Buggy` mutation checks.
   - `smt-proof-z3`: Z3 `QF_BV` wrap-around, bounds, and guard proofs.
   - `protocol-model-checking`: Native TLA+/TLC, Rust `loom`/`proptest`/`kani`, and C `cbmc`.
3. **Sanitization & Self-Tests**: `scripts/preflight_sanitize.py` (zero permanent exemptions) and `tests/test_formal_verification.py`.

## Setup

```bash
python3 scripts/setup.py
python3 scripts/setup.py --check-tla   # optional: verifies native Java + tla2tools.jar / tlc
```

## Verification

```bash
python3 scripts/verify_plugin.py --install-hooks
python3 scripts/verify_plugin.py
python3 scripts/preflight_sanitize.py --root . --check-skill-decoupling
```
