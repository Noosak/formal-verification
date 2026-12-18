---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded design and code (pre-code design boundary and admission-contract proofs, selecting between Z3 SMT proofs, TLA+/TLC model checking, Rust Kani/Loom, C CBMC, and Lean 4; preventing vacuous proofs; and mapping counterexamples back to specs, source code, and regression tests). Use before writing code on high-risk designs or when proving invariants, verifying protocol/concurrency safety, checking arithmetic/bitfield equivalence, or validating state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — **highest ROI is before writing implementation code**, catching design-level boundary, invariant, and concurrency flaws while changes are still cheap.

## 0. Pre-Code Design-Time Verification (Prove Before Implementing)

Before expanding implementation code on a new subsystem, protocol, state machine, or cross-layer refactor:
1. **Prove boundary contract consistency (`Advertised(s) => Admissible(s)`) across all regimes**: Verify that every guarantee or capability exported across a module boundary (e.g., concurrency limits, max payload/request bounds, alignment constraints, state preconditions, or readiness queries) holds unconditionally inside the implementing layer across **all** supported or negotiated runtime capability regimes (quantifying over every valid granularity — block, packet, page, or word size — rather than hardcoding a single default), without starvation, deadlock, or hidden internal-partitioning leaks. Consolidate duplicate wrappers, codecs, or bound formulas across both parallel tracks and single-track layer extractions into one canonical decision source (retiring superseded copies or locking unavoidable cross-layer mirrors with compile-time equality assertions at the bridging layer) rather than proving parallel copies.
2. **Falsify the abstract design upfront**: Encode bounds/wrap-around/guard invariants (Z3) and ownership/lifecycle/cancellation interleavings (TLA+) directly from the design spec or ADR. Fix every design-level counterexample *before* coding.
3. **Separate discrete formal proofs from runtime environment, numerical, and storage-media behavior**: Formal methods prove *logic, fixed-width integer arithmetic, guard, boundary, and discrete concurrency* properties under explicit step models; they do not automatically verify *OS scheduling jitter, blocking-I/O latency, hardware timing, floating-point (`IEEE-754` non-associativity, rounding, `NaN`/`Inf`/subnormal poison), fixed-point/quantized limit cycles, SIMD/accelerator warp-width divergence, or physical torn-write media behavior*. Whenever discrete proofs abstract over runtime dynamics, numerical kernels, or durable writes, pair them with controlled empirical measurement, a **Cross-Backend Numerical Parity & Poison Gate** (reference CPU check + poison injection), and a **Crash-Consistency Durability Check** (`temp -> fsync -> atomic rename` or A/B journaled slots) before committing to full expansion.

## 1. Decide whether formal verification earns its cost

**High ROI targets (verify these):**
- Boundary & admission contracts (does every exported capability or readiness query satisfy `Advertised(s) => Admissible(s)` under all reachable internal states?)
- Modular arithmetic & wrap-around (sequence numbers, sliding windows, timestamps, deadlines/timeouts, bounded-buffer indices)
- Guard precision & non-interference (necessary-and-sufficient guard exactness, idempotent event consumption, cascading retry budget monotonicity via a single retry owner or strictly decreasing `RetryBudget` to bound worst-case amplification, hysteresis separation with `enter` vs. `exit` predicates disjoint across boundary jitter for adaptive mode switches, and liveness under recurrent faults)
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
3. **Programmatic source anchoring & fail-closed runner discipline.** Tag unmeasured external-environment assumptions as `[Unverified Environment Axiom]` until empirically confirmed. Once code exists, parse source constants, bit-widths, and guards directly in verification scripts (failing on `DRIFT`) instead of hand-copying literals, anchor transitions to `file:line` spans, and test cross-boundary contracts via shared artifacts/fixtures rather than symmetric mocks. Automated formal gate runners MUST require every configured engine (`SMT`, model checker, source-anchor check) by default and exit non-zero when a required solver or binding is unavailable; degraded/partial runs MUST require an explicit opt-out flag and print `PARTIAL / UNVERIFIED`, never `PASSED`.
4. **Topology, outer-entry & lifecycle fidelity (`code ↔ model`).** Match concurrency boundaries to actual serialization domains (never model co-serialized work on one executor/lock as independent parallel actors), route modeled transitions through the actual outermost entry/wrapper rather than inner shortcuts, model unreliable/partial-failure steps wherever state reset depends on completion, and verify every source path touching a protected state maps to the model (or an explicitly justified exemption).
5. **Necessary-and-sufficient guard exactness & non-tautology.** Bind guards to exact implementation boolean predicates rather than paraphrases; prove both post-action invariant safety AND that the exact code guard triggers only when its required triggering condition holds, never prematurely or unconditionally. Check implication polarity and non-tautology (`A => B` vs `B => A`), and falsify every defensive toggle `1:1`.
6. **Abstraction-seam handoff, stale-proof retirement & empirical reachability.** Assign every detail folded out of a coarse model (e.g., memory ordering, intra-object offsets, internal branch order) to a lower-level verifier (`loom`, CBMC, sanitizer, or targeted test). Delete or rewrite proofs anchored to superseded contracts instead of keeping dead green checks, and disclose whether empirical tests actually reached boundary transitions (limits, rejections, fallbacks, recovery) versus interior-only happy paths.
7. **Turn every counterexample into a real test.** When Z3, TLC, Kani, or CBMC finds a counterexample, fix the design immediately if pre-code, or translate the concrete witness into a deterministic unit/regression test against the real codebase before fixing.

## 4. Reporting format

Always state plainly:
- **Exact property verified** (in math/logic + plain language)
- **Tool & scope** (e.g., Z3 `QF_BV` exhaustive over all 32-bit unsigned values; TLC bounded to `N=3` items, `W=2` window)
- **Vacuity / assumption check** (passed, and what real code lines match the modeled assumptions)
- **Result** (`PROVED`, `COUNTEREXAMPLE` with concrete witness + `file:line`, or `UNKNOWN`/timeout)
- **Residual gap** (what the proof does *not* cover, e.g., lower-level handoffs, hardware timing, unmodeled FFI callers, or boundary regimes not reached by tests)
