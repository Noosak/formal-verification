---
name: smt-proof-z3
description: "Practical Z3 SMT-LIB2 theorem proving workflow using the z3_smt MCP server for bit-vector wrap-around, sliding-window arithmetic, deadline comparisons, buffer bounds, codec/optimization equivalence, and state-transition invariants. Use when formally proving arithmetic, bit-level, bounds, or state-guard properties."
---

# SMT Proofs with Z3 (`z3_smt` MCP)

Use the connected **`z3_smt`** MCP server (`prove_property` and `check_smt2`) to exhaustively verify properties across the entire input domain (all 2^32 / 2^64 bit-vector values) instead of relying on ad-hoc test cases.

## Standard workflow

### Step 1. Translate the exact machine semantics & parse source constants
Match the implementation's *actual* types and anchor every extracted constant to real source:
- Do not replace fixed-width integers with unbounded `Int`/`QF_LIA` when subtraction, addition, narrowing casts (e.g. `(u16)(x + pad)`), or multi-byte access tails (`ZeroExt(addr) + width <= 2^W`) can wrap.
- Parse constants, bit-widths, and guard thresholds programmatically from real source (`ANCHOR DRIFT` failure on mismatch) rather than hand-copying literals.
- Never assume the theorem's conclusion (e.g., `assume(ops <= limit)` to prove `ops <= limit`) or leave guard formulas unanchored from production code.
- Unsigned `u16` / `u32` / `u64` -> `(_ BitVec 16)` / `(_ BitVec 32)` / `(_ BitVec 64)` with `bvadd`, `bvsub`, `bvult`, `bvule`, `bvugt`, `bvlshr`, `bvshl`, `bvand`, `bvor`.
- Signed `i32` / `i64` -> `bvslt`, `bvsle`, `bvashr`, plus explicit overflow checks (`(not (= a #x80000000))` when negating/dividing).
- Ring buffers / arrays -> `(Array (_ BitVec 32) (_ BitVec 8))` or bounded indices with modulo/power-of-two masking.
- Anchor bindings must point at the actual call-site or guard expression (never bare `extern` declarations, prototypes, or comments).
- Check wider-to-narrower platform integer casts (e.g., 64-bit `usize` -> 32-bit `u32` or `size_t` -> `uint32_t`) using exact `QF_BV` narrowing bounds backed by runtime `try_from` / `<= size_of::<T>()` guards.

### Step 2. Always use `prove_property` (or `prove_batch`) with `check_vacuity=True`
Pass declarations and domain preconditions in `declarations_and_assumptions_smt2`, and the target safety/equivalence claim in `property_smt2`:
- `PROVED`: Assumptions are satisfiable (returns a concrete `vacuity_witness` model when `return_witness=True`) AND `(not property)` is `UNSAT`.
- `VACUOUS_ASSUMPTIONS`: Your preconditions contradict each other. Fix the model before claiming anything.
- `COUNTEREXAMPLE`: Z3 returned exact bit-vector values that break the property! Map them directly back to the C/Rust code and write a failing regression test with those exact numbers.
- For multi-lemma boundary audits, use `prove_batch` (up to 32 theorems per call) to avoid redundant round-trips.

### Step 3. High-value proof templates

#### A. Modular wrap-around (sequence numbers, sliding windows, deadlines)
Model a 32-bit wrapping sequence/timestamp comparison (`(int32_t)(a - b) < 0` vs unsigned window range `bvult (bvsub seq base) win_size`):
```smt2
(declare-const base (_ BitVec 32))
(declare-const seq  (_ BitVec 32))
(declare-const win  (_ BitVec 32))
(assert (bvugt win (_ bv0 32)))
(assert (bvule win (_ bv1024 32)))
```
Then prove transitivity, non-overlap between in-window and retired ranges, or equivalence across wrap-around (`#xffffffff -> #x00000000`).

#### B. Optimization / refactor equivalence
Declare symbolic inputs, define both `old_fn` and `new_fn` (via `define-fun`), and prove `(= (old_fn x y) (new_fn x y))` over all inputs (or under explicit documented preconditions).

#### C. Buffer / slice bounds safety
Prove that for any valid header fields (`offset`, `len`, `cap`), `bvadd offset len` neither overflows (`bvuge (bvadd offset len) offset`) nor exceeds `cap`, and that every index accessed stays strictly `< cap`.

#### D. State-machine guard completeness & contract coherence
Encode the implementation's exact state enum and guard predicates; prove:
1. No reachable transition violates an invariant (`Inv(s) /\ Step(s, s') => Inv(s')`).
2. Mutually exclusive branches never overlap (`not (guard_a /\ guard_b)`).
3. Every valid input matches at least one defined transition when totality is required.
4. **Idempotent trigger consumption**: once a causal trigger or event window is consumed by a transition, it is cleared or invalidated so repeated/cascading evaluations of the same episode cannot fire the effect more than once.
5. **Necessary-and-sufficient guard exactness & polarity check**:
   - Prove both post-action invariant safety AND that the exact code guard triggers only when its required triggering condition holds, never prematurely or unconditionally.
   - Explicitly verify implication polarity and non-tautology (`A => B` vs `B => A`) so reversed or vacuously true implications never pass.
6. **Published-vs-enforced contract coherence (`Advertised(s) => Admissible(s)`)**: any capability, limit, or readiness value exported across a module boundary must imply acceptance by the internal admission guard across all reachable states; validate cross-boundary contracts against shared fixtures/vectors rather than symmetric mocks.

#### E. Optional recipe: rate/capacity envelopes & recurrent-fault progress (queueing / rate-regulated systems only)
When verifying a queueing, admission-control, or rate-regulated subsystem (skip for ordinary state machines or codecs):
1. **Saturation & mode-entry margin**: prove backpressure/exit guards activate at or before the current regime's throughput-vs-capacity limit, and any transition into a higher-demand regime checks a strict feasibility margin against the target regime's limit.
2. **Recurrent-fault net progress**: for bounded-window accumulators or recovery counters facing recurring faults, prove net window progress stays strictly positive so convergence completes in bounded steps rather than starving under periodic resets.

## Guardrails
- Keep each proof small and modular (one invariant or equivalence per `prove_property` call) so Z3 solves in milliseconds instead of timing out.
- If Z3 returns `UNKNOWN` on nonlinear arithmetic (`NIA` / large `bvmul`), split into lemmas, narrow bit-width to search for counterexamples first (e.g. 8-bit/16-bit), or isolate the nonlinear sub-expression.
- Never claim a proof covers the source file unless you have checked every operator, signedness, and cast against the exact C/Rust lines.

## Boundary & Stop Conditions

- **Out of boundary**: `QF_BV` SMT cannot verify multi-actor concurrent interleavings (use `protocol-model-checking`), continuous physics, or float/SIMD hardware parity.
- **Forbidden wrong defaults**: Never substitute unbounded `Int` for wrapping fixed-width math, assume the conclusion (circular assumptions), hand-copy unanchored constants, or fall back to Python sampling when `z3_smt` is offline.
- **Fail-closed stop**: Stop on `VACUOUS_ASSUMPTIONS`, `UNKNOWN`/timeout without narrowing lemmas, `ANCHOR DRIFT`, or offline `z3_smt` (`[BLOCKED_MISSING_PREREQ]`) instead of claiming `PROVED`.
