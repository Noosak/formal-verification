---
name: smt-proof-z3
description: "Short pitfall card for Z3 SMT-LIB2 bit-vector wrap-around, bounds, codec equivalence, and guard proofs."
---

## Pitfalls & Red Lines
- Use exact `QF_BV` bit-widths and signedness (`bvadd`/`bvsub`/`bvult`/`bvslt`) for fixed-width math; never substitute unbounded `Int` where wrap or narrowing casts occur.
- Always run `check_vacuity=True` (`SAT` witness on assumptions) before trusting `UNSAT`; stop on `VACUOUS_ASSUMPTIONS`.
- Never assume the conclusion (`assume(ops <= limit)` to prove `ops <= limit`); check implication polarity (`A => B` vs `B => A`).
- Anchor constants to actual guard/call-site expressions, never bare prototypes or comments.
- Keep lemmas small and modular; narrow bit-widths first to hunt counterexamples when nonlinear arithmetic returns `UNKNOWN`.

## Native Tools & Authoritative Sources
- `z3_smt` MCP (`prove_property`, `prove_batch`, `check_smt2`) and native `z3`.
- Convert every `COUNTEREXAMPLE` witness into a deterministic failing test before fixing code.

## Stop Boundaries
- Multi-actor interleavings belong in `protocol-model-checking`; physics/float parity are `[OUT_OF_BOUNDARY]`; offline `z3_smt` is `[BLOCKED_MISSING_PREREQ]`.
