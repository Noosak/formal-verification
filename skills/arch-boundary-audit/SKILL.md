---
name: arch-boundary-audit
description: "Short pitfall card for tri-pillar boundary audits (structural DAG rules, Z3 source-anchored bounds, TLA+/TLC paired _Buggy mutations)."
---

## Pitfalls & Red Lines
- Enforce one-way layer ranks (`Upper -> Lower`) and sibling disjointness (`A ⊥ B`) transitively, including private FFI encapsulation.
- Fail closed if dependency scanning parses `0` edges; include negative self-tests that inject a forbidden edge.
- Extract Z3 constants and bit-widths directly from source (never hand-copy literals) and run `check_vacuity=True`.
- Require TLA+ `SANY` pass, `distinct_states > 0`, `-coverage 1` with `0` dead actions, and `1:1` natural failing `*_Buggy.cfg` kills.
- Hand off IEEE-754/SIMD math to reference parity tests and folded-out atomicity seams to `loom`/`CBMC`/sanitizers.

## Native Tools & Authoritative Sources
- Native project DAG/build checks, `z3_smt` MCP / native `z3`, native `tlc` / `java`, and `references/audit-templates.md`.

## Stop Boundaries
- Emit `[BLOCKED_MISSING_PREREQ]` when solvers or anchors are absent; emit `[OUT_OF_BOUNDARY]` for throughput, latency, or physical board behavior.
