---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded design and code (pre-code design boundary and admission-contract proofs, selecting between Z3 SMT proofs, TLA+/TLC model checking, Rust Kani/Loom, C CBMC, and Lean 4; preventing vacuous proofs; and mapping counterexamples back to specs, source code, and regression tests). Use before writing code on high-risk designs or when proving invariants, verifying protocol/concurrency safety, checking arithmetic/bitfield equivalence, or validating state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — **highest ROI is before writing implementation code**, catching design-level boundary, invariant, and concurrency flaws while changes are still cheap.

## 0. Pre-Code Design-Time Verification (Prove Before Implementing)

Before expanding implementation code on a new subsystem, protocol, state machine, or cross-layer refactor:
1. **Prove boundary contract consistency (`Advertised(s) => Admissible(s)`)**: Verify that every guarantee or capability exported across a module boundary (e.g., concurrency limits, max payload/request bounds, state preconditions, or readiness queries) holds unconditionally inside the implementing layer without starvation, deadlock, or hidden internal-partitioning leaks.
2. **Falsify the abstract design upfront**: Encode bounds/wrap-around/guard invariants (Z3) and ownership/lifecycle/cancellation interleavings (TLA+) directly from the design spec or ADR. Fix every design-level counterexample *before* coding.
3. **Separate discrete formal proofs from runtime environment behavior**: Formal methods prove *logic, arithmetic, guard, boundary, and discrete concurrency* properties under explicit step models; they do not measure *OS scheduling jitter, blocking-I/O latency, hardware timing, or external workload dynamics*. Whenever a design depends on quantitative runtime or external-environment assumptions, pair the formal proof with controlled empirical measurement before committing to full expansion.

## 1. Decide whether formal verification earns its cost

**High ROI targets (verify these):**
- Boundary & admission contracts (does every exported capability or readiness query satisfy `Advertised(s) => Admissible(s)` under all reachable internal states?)
- Modular arithmetic & wrap-around (sequence numbers, sliding windows, timestamps, deadlines/timeouts, bounded-buffer indices)
- Guard precision & non-interference (two-sided transition guards including `NoPrematureTrigger` on destructive/fallback paths, idempotent event consumption, and liveness under recurrent faults)
- Bitfield packing/unpacking, wire codecs, parser bounds, and optimization equivalence ("does the fast version equal the reference?")
- Lifecycle & concurrent interleavings (dynamic create/open/destroy/reconfigure, borrow/return ownership, idempotent retry/recovery, packet loss/reorder/duplicate delivery, producer/consumer handoff, deadlock/livelock freedom)
- Narrow `unsafe` Rust or C pointer/bounds logic

**Skip formal verification when:**
- A cheap unit test or type-system constraint already closes the risk completely.
- The uncertainty is external hardware/OS timing or physical environment behavior rather than logic or state transitions (verify those empirically instead).

## 2. Pick the right tool for the bug class

| Problem class | Best engine | Companion skill |
| :--- | :--- | :--- |
| Bit-vectors, wrap-around, overflow, bounds, boundary/admission contracts, codec/optimization equivalence, two-sided guard precision | **Z3 SMT** (`z3_smt` MCP — ready immediately) | `smt-proof-z3` |
| Concurrent protocols, multi-thread/multi-core/distributed interleavings, packet loss/reorder/timeout, deadlock & liveness | **TLA+ / TLC** (`tlc` CLI / `java`) or Rust **`loom`** | `protocol-model-checking` |
| Bounded memory/panic/overflow/assertion safety directly on real Rust or C code | **Kani** (Rust) / **CBMC** (C/C++) | `protocol-model-checking` |
| Unbounded inductive proofs, algebraic theorems, or deep functional refinement | **Lean 4** (`bv_decide` / tactic proofs) / **Verus** / **Frama-C** | Document assumptions & check zero `sorry`/`admit` |

## 3. Non-negotiable proof hygiene

1. **Check for vacuity first.** Always prove that your preconditions/assumptions are satisfiable (`SAT`) before claiming `Assumptions => Property` is `UNSAT` when negated. Contradictory preconditions prove *anything* vacuously (`z3_smt`'s `prove_property` enforces this automatically).
2. **Zero hidden axioms or escape hatches.** Never leave `sorry`, `admit`, `assume(false)`, or silently narrowed bounds (`len < 2`) without stating the exact bound in the report.
3. **Separate model from code, audit assumptions & prevent drift.** A pre-code proof over an abstract SMT or TLA+ model verifies the *design* under explicit assumptions, not that the external environment or later edits match it. Tag unmeasured external-environment assumptions as `[Unverified Environment Axiom]` until empirically confirmed; once code is written, anchor every constant and transition to exact `file:line` spans and re-run affected proofs whenever anchored bounds or guards change.
4. **Bidirectional entry exhaustiveness (`code ↔ model`).** Verify both directions: every modeled action maps to real source lines, and *every* source path creating, mutating, enforcing, or unblocking a protected invariant maps to a modeled transition or an explicitly justified exemption.
5. **Two-sided guard fidelity.** Bind guards to exact implementation boolean predicates rather than idealized paraphrases; for irreversible, rejecting, or fallback actions, verify both post-action safety and `NoPrematureTrigger` (the action cannot fire while a strictly preferred non-destructive path remains valid).
6. **Abstraction-seam handoff, stale-proof retirement & empirical reachability.** Assign every detail folded out of a coarse model (e.g., memory ordering, intra-object offsets, internal branch order) to a lower-level verifier (`loom`, CBMC, sanitizer, or targeted test). Delete or rewrite proofs anchored to superseded contracts instead of keeping dead green checks, and disclose whether empirical tests actually reached boundary transitions (limits, rejections, fallbacks, recovery) versus interior-only happy paths.
7. **Turn every counterexample into a real test.** When Z3, TLC, Kani, or CBMC finds a counterexample, fix the design immediately if pre-code, or translate the concrete witness into a deterministic unit/regression test against the real codebase before fixing.

## 4. Reporting format

Always state plainly:
- **Exact property verified** (in math/logic + plain language)
- **Tool & scope** (e.g., Z3 `QF_BV` exhaustive over all 32-bit unsigned values; TLC bounded to `N=3` items, `W=2` window)
- **Vacuity / assumption check** (passed, and what real code lines match the modeled assumptions)
- **Result** (`PROVED`, `COUNTEREXAMPLE` with concrete witness + `file:line`, or `UNKNOWN`/timeout)
- **Residual gap** (what the proof does *not* cover, e.g., lower-level handoffs, hardware timing, unmodeled FFI callers, or boundary regimes not reached by tests)
