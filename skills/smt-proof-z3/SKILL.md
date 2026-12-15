---
name: smt-proof-z3
description: "Practical Z3 SMT-LIB2 theorem proving workflow using the z3_smt MCP server for bit-vector wrap-around, sliding-window arithmetic, deadline comparisons, buffer bounds, codec/optimization equivalence, and state-transition invariants. Use when formally proving arithmetic, bit-level, bounds, or state-guard properties."
---

# SMT Proofs with Z3 (`z3_smt` MCP)

Use the connected **`z3_smt`** MCP server (`prove_property` and `check_smt2`) to exhaustively verify properties across the entire input domain (all 2^32 / 2^64 bit-vector values) instead of relying on ad-hoc test cases.

## Standard workflow

### Step 1. Translate the exact machine semantics
Match the implementation's *actual* types — do not replace fixed-width integers with unbounded math `Int` unless overflow is impossible:
- Unsigned `u16` / `u32` / `u64` -> `(_ BitVec 16)` / `(_ BitVec 32)` / `(_ BitVec 64)` with `bvadd`, `bvsub`, `bvult`, `bvule`, `bvugt`, `bvlshr`, `bvshl`, `bvand`, `bvor`.
- Signed `i32` / `i64` -> `bvslt`, `bvsle`, `bvashr`, plus explicit overflow checks (`(not (= a #x80000000))` when negating/dividing).
- Ring buffers / arrays -> `(Array (_ BitVec 32) (_ BitVec 8))` or bounded indices with modulo/power-of-two masking.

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

#### D. State-machine guard completeness & transition accounting
Encode state enum + guard predicates; prove:
1. No reachable transition violates an invariant (`Inv(s) /\ Step(s, s') => Inv(s')`).
2. Mutually exclusive branches never overlap (`not (guard_a /\ guard_b)`).
3. Every valid input matches at least one defined transition when totality is required.
4. **Single-charge event accounting**: a causal trigger/window consumed by a transition is invalidated on consumption so cascading steps from one episode cannot charge counters or penalties multiple times.

#### E. Stability envelopes & progress under bounded disturbance (Little's Law)
Applicable to any multi-mode, bounded-concurrency, or hysteretic system (admission control, load shedding, rate regulation, queue drainage) with concurrency bound $N$, mode demand rate $\lambda(m)$ (period $T_m = 1/\lambda(m)$), and service latency $W$:
1. **Current-mode overload coverage**: prove exit/backpressure triggers activate at or before the current mode's Little's-Law stability limit $\lambda(m) \cdot W \le N$ ($W \le N \cdot T_m$), ruling out silent saturation blind spots.
2. **Target-mode entry feasibility**: prove any transition from mode $m \to m'$ checks that current conditions satisfy a strict margin inside the *target* mode's stability envelope ($\lambda(m') \cdot W \le \alpha \cdot N$, $\alpha < 1$), preventing guaranteed immediate rejection/oscillation.
3. **Recurrent-disturbance net progress**: for any accumulator or convergence timer facing at most $b$ bounded disturbance steps per $K$-step window, prove net window gain stays positive (`(K - b) * gain > b * penalty`) and reaches its threshold in bounded steps (catches hard-reset starvation that untimed fairness hides).

## Guardrails
- Keep each proof small and modular (one invariant or equivalence per `prove_property` call) so Z3 solves in milliseconds instead of timing out.
- If Z3 returns `UNKNOWN` on nonlinear arithmetic (`NIA` / large `bvmul`), split into lemmas, narrow bit-width to search for counterexamples first (e.g. 8-bit/16-bit), or isolate the nonlinear sub-expression.
- Never claim a proof covers the source file unless you have checked every operator, signedness, and cast against the exact C/Rust lines.
