---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded code (selecting between Z3 SMT proofs, TLA+/TLC model checking, Rust Kani/Loom, C CBMC, and Lean 4; preventing vacuous proofs; and mapping counterexamples back to source code and regression tests). Use when proving invariants, verifying protocol/concurrency safety, checking arithmetic/bitfield equivalence, or validating high-risk state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — not as ceremony for ordinary CRUD code.

## 1. Decide whether formal verification earns its cost

**High ROI targets (verify these):**
- Modular arithmetic & wrap-around (sequence numbers, sliding windows, timestamps, deadlines/timeouts, ring-buffer indices)
- Bitfield packing/unpacking, wire codecs, parser bounds, and optimization equivalence ("does the fast version equal the reference?")
- State-machine & lifecycle invariants (slot borrow/return, session transitions, idempotent retry/recovery, no double-free or use-after-release)
- Multi-core / multi-thread / network interleavings (packet loss, reorder, duplicate ACK, producer/consumer handoff, deadlock/livelock freedom)
- Narrow `unsafe` Rust or C pointer/bounds logic

**Skip formal verification when:**
- A cheap unit test or type-system constraint already closes the risk completely.
- The uncertainty is external hardware/OS behavior rather than logic or state transitions (verify those empirically instead).

## 2. Pick the right tool for the bug class

| Problem class | Best engine | Companion skill |
| :--- | :--- | :--- |
| Bit-vectors, wrap-around, overflow, bounds, codec/optimization equivalence, transition guard completeness | **Z3 SMT** (`z3_smt` MCP — ready immediately) | `smt-proof-z3` |
| Concurrent protocols, multi-thread/multi-core/distributed interleavings, packet loss/reorder/timeout, deadlock & liveness | **TLA+ / TLC** (`tlc` CLI / `java`) or Rust **`loom`** | `protocol-model-checking` |
| Bounded memory/panic/overflow/assertion safety directly on real Rust or C code | **Kani** (Rust) / **CBMC** (C/C++) | `protocol-model-checking` |
| Unbounded inductive proofs, algebraic theorems, or deep functional refinement | **Lean 4** (`bv_decide` / tactic proofs) / **Verus** / **Frama-C** | Document assumptions & check zero `sorry`/`admit` |

## 3. Non-negotiable proof hygiene

1. **Check for vacuity first.** Always prove that your preconditions/assumptions are satisfiable (`SAT`) before claiming `Assumptions => Property` is `UNSAT` when negated. Contradictory preconditions prove *anything* vacuously (`z3_smt`'s `prove_property` enforces this automatically).
2. **Zero hidden axioms or escape hatches.** Never leave `sorry`, `admit`, `assume(false)`, or silently narrowed bounds (`len < 2`) without stating the exact bound in the report.
3. **Separate model from code.** A proof over an abstract SMT or TLA+ model proves the *design*, not that the C/Rust implementation faithfully matches the model. Explicitly list every modeling assumption and cross-check it against exact `file:line` source lines.
4. **Turn every counterexample into a real test.** When Z3, TLC, Kani, or CBMC finds a counterexample, translate the concrete witness into a deterministic unit/regression test against the real codebase before fixing.

## 4. Reporting format

Always state plainly:
- **Exact property verified** (in math/logic + plain language)
- **Tool & scope** (e.g., Z3 `QF_BV` exhaustive over all 32-bit unsigned values; TLC bounded to `N=3` slots, `W=2` window)
- **Vacuity / assumption check** (passed, and what real code lines match the modeled assumptions)
- **Result** (`PROVED`, `COUNTEREXAMPLE` with concrete witness + `file:line`, or `UNKNOWN`/timeout)
- **Residual gap** (what the proof does *not* cover, e.g. hardware timing or unmodeled FFI callers)
