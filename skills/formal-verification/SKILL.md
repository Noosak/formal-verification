---
name: formal-verification
description: "Short pitfall card for formal proof hygiene (Z3 anti-vacuity, TLA+/TLC _Buggy mutation checks, Kani/Loom/CBMC routing)."
---

## Pitfalls & Red Lines
- Check assumptions are `SAT` (anti-vacuity) before trusting negated-property `UNSAT`; never assume the conclusion.
- Ban `sorry`, `admit`, `assume(false)`, and silent domain narrowing.
- Never substitute unbounded `Int` for wrapping fixed-width integers or replace missing solvers with toy scripts/`exit 0` shims.
- Pair every TLA+ defense toggle `1:1` with a natural failing `*_Buggy.cfg` (no Flag-Echo mutations).
- Hand off folded-out `atomicity`/`abstraction` seams to `loom`, `CBMC`, sanitizers, or numerical parity tests.
- Retire or re-verify proofs immediately whenever anchored source constants, widths, or guards change.

## Native Tools & Authoritative Sources
- Arithmetic/bounds/guards: `z3_smt` MCP (`prove_property` / `prove_batch`) or native `z3` (`smt-proof-z3`).
- Concurrency/lifecycle: native `tlc`/`java -jar tla2tools.jar`, Rust `loom`/`kani`, C `cbmc` (`protocol-model-checking`).
- Boundary templates: `arch-boundary-audit/references/audit-templates.md`.

## Stop Boundaries
- Analog/SI/thermal physics, IEEE-754 drift, and real-hardware timing are `[OUT_OF_BOUNDARY]`.
- Emit `[BLOCKED_MISSING_PREREQ]` when a required solver is unavailable.
