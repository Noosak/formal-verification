---
name: smt-proof-z3
description: "Practical Z3 SMT-LIB2 theorem proving workflow using the z3_smt MCP server for bit-vector wrap-around, sliding-window arithmetic, deadline comparisons, buffer bounds, codec/optimization equivalence, and state-transition invariants. Use when formally proving arithmetic, bit-level, bounds, or state-guard properties."
---

# SMT Proofs with Z3 (`z3_smt` MCP)

Use **`z3_smt`** (`prove_property`, `prove_batch`, `check_smt2`) to prove arithmetic, bounds, codec, and guard properties over all bit-vectors. Shared proof hygiene (anti-vacuity, source anchoring, reporting) lives in `formal-verification`; this card covers `QF_BV` encoding, MCP calls, and solver pitfalls.

## 1. `QF_BV` Machine Semantics & Cast Pitfalls
- Never substitute unbounded `Int`/`QF_LIA` when fixed-width addition, subtraction, narrowing casts (`(u16)(x + pad)`), or multi-byte tails (`ZeroExt(addr) + width <= 2^W`) can wrap.
- Unsigned `u16`/`u32`/`u64` -> `(_ BitVec 16)`/`32`/`64` with `bvadd`, `bvsub`, `bvult`, `bvule`, `bvugt`, `bvlshr`, `bvshl`, `bvand`, `bvor`.
- Signed `i32`/`i64` -> `bvslt`, `bvsle`, `bvashr`, plus explicit `INT_MIN` (`(not (= a #x80000000))`) guards on negation/division.
- Ring buffers/arrays -> `(Array (_ BitVec 32) (_ BitVec 8))` or power-of-two masked indices.
- Check wider-to-narrower casts (`usize -> u32`, `size_t -> uint32_t`) using exact `QF_BV` narrowing bounds backed by runtime `try_from` / `<= size_of::<T>()` guards.
- Anchor extracted constants to the actual call-site or guard expression — never bare `extern` declarations, prototypes, or comments.

## 2. `z3_smt` MCP Invocation
- Always call `prove_property` (or `prove_batch`, up to 32 theorems per call) with `check_vacuity=True`:
  - `PROVED`: assumptions have a concrete SAT `vacuity_witness` (`return_witness=True`) AND `(not property)` is `UNSAT`.
  - `VACUOUS_ASSUMPTIONS`: preconditions contradict each other — fix the model before trusting anything.
  - `COUNTEREXAMPLE`: concrete bit-vectors break the property — map directly to C/Rust and write a failing regression test with those exact inputs.

## 3. High-Value SMT-LIB2 Templates

### A. Modular wrap-around (sequences, sliding windows, deadlines)
Model 32-bit wrapping comparisons (`(int32_t)(a - b) < 0` vs `bvult (bvsub seq base) win`):
```smt2
(declare-const base (_ BitVec 32))
(declare-const seq  (_ BitVec 32))
(declare-const win  (_ BitVec 32))
(assert (bvugt win (_ bv0 32)))
(assert (bvule win (_ bv1024 32)))
```
Prove transitivity, in-window vs. retired non-overlap, or equivalence across `#xffffffff -> #x00000000`.

### B. Refactor / optimization equivalence
Define `old_fn` and `new_fn` via `define-fun` and prove `(= (old_fn x y) (new_fn x y))` across all inputs (or explicit preconditions).

### C. Buffer / slice bounds safety
Prove valid header fields (`offset`, `len`, `cap`) satisfy non-overflow `bvuge (bvadd offset len) offset` and strict `< cap` indexing.

### D. State-machine guards & contract coherence
Encode exact state enums and guard predicates to prove:
1. Inductive transition safety (`Inv(s) /\ Step(s, s') => Inv(s')`), branch mutual exclusion (`not (guard_a /\ guard_b)`), and totality where required.
2. **Idempotent trigger consumption**: consumed triggers/windows cannot re-fire cascading effects in the same episode.
3. **Two-sided guard exactness & polarity**: guard fires if and only if its triggering condition holds; check `A => B` vs `B => A`.
4. **Contract coherence (`Advertised(s) => Admissible(s)`)**: every exported limit/readiness value implies acceptance by the internal admission guard across reachable states.

### E. Rate/capacity envelopes & recurrent-fault progress
1. **Saturation & mode-entry margin**: exit/backpressure guards trigger at or before regime limits; upshifts check strict feasibility margin.
2. **Recurrent-fault net progress**: bounded recovery accumulators make strictly positive net progress under periodic resets.

## 4. Solver Guardrails & Stop Conditions
- Keep proofs modular (one invariant per call) so Z3 finishes in milliseconds.
- On `UNKNOWN`/timeout in nonlinear math (`NIA` / large `bvmul`), split into lemmas, narrow bit-width (8/16-bit) to hunt counterexamples first, or isolate the nonlinear term.
- **Out of boundary**: Multi-actor interleavings (`protocol-model-checking`), continuous physics, or float/SIMD hardware parity.
- **Fail-closed stop**: Stop on `VACUOUS_ASSUMPTIONS`, unresolved `UNKNOWN`/timeout, mismatched source constants/bit-widths, or offline `z3_smt` (`[BLOCKED_MISSING_PREREQ]`).
