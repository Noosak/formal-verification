# Formal Verification Plugin

A portable AI coding agent plugin providing:

1. **Local Z3 SMT-LIB2 MCP Server (`z3_smt`)**: `z3_info`, `check_smt2`, `prove_property` (with automatic anti-vacuity SAT witness checks), and `prove_batch`.
2. **Domain Verification Skills (`skills/*/SKILL.md`)**:
   - `formal-verification`: Proof routing, pre-code boundary coherence, and anti-vacuity hygiene.
   - `arch-boundary-audit`: Structural DAG, source-anchored Z3 bounds, TLA+/TLC `_Buggy` mutations, and Modeling Fidelity Gate.
   - `smt-proof-z3`: Z3 `QF_BV` wrap-around, equivalence, buffer bounds, guard, and envelope templates.
   - `protocol-model-checking`: TLA+/TLC, Rust `loom`/`proptest`/`kani`, and C `cbmc` workflows.
3. **Thin Native Utilities**:
   - `skills/arch-boundary-audit/scripts/run_tlc.py` (`<= 150 L`, pure stdlib): Runs `SANY`, positive TLC (`-coverage 1`, `distinct_states > 0`, `0` dead actions), and parallel `*_Buggy*.cfg` mutation kills directly via native Java/`tla2tools.jar` or `tlc`/`sany`.
   - `tests/test_formal_verification.py`: Verifies `z3_mcp_server.py`, `run_tlc.py` (`<= 150 L` live `TokenLease.tla`), and skill hygiene.

## Setup & Verification

```bash
python3 scripts/setup.py
python3 scripts/setup.py --check-tla
python3 skills/arch-boundary-audit/scripts/run_tlc.py \
  --spec skills/arch-boundary-audit/examples/TokenLease.tla \
  --config skills/arch-boundary-audit/examples/TokenLease.cfg
python3 scripts/verify_plugin.py --install-hooks
python3 scripts/verify_plugin.py
```
