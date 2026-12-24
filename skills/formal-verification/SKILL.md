---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded design and code (pre-code boundary/admission proofs, Z3 SMT, TLA+/TLC, Kani/Loom, CBMC, Lean 4; slot/handle epoch fencing, drain-before-free teardown, monotonic vs. cross-domain timebases, capability negotiation, and queue/ring backpressure). Use before coding high-risk boundaries or when changing invariants, timers, fencing, teardown, or state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — **highest ROI is before writing implementation code**, catching boundary, invariant, and concurrency flaws while changes are still cheap.

## 1. When Formal Verification Earns Its Cost

**High-ROI targets (verify before expanding implementation):**
- Boundary & admission coherence (`Advertised(s) => Admissible(s)` across **all** negotiated block/packet/page/word granularities, consolidated into one canonical decision source with legacy duplicates removed).
- Modular bit-vector wrap-around, `offset + len` ingress bounds, codec/refactor equivalence, and isolated local monotonic timebases.
- If-and-only-if guard exactness (prove both sufficiency `A => B` and necessity `B => A`), idempotent trigger consumption, monotonic `RetryBudget`, and `enter != exit` hysteresis.
- Decoupled IPC/wire capability & version negotiation, lossless discrete control vs. counted lossy rings, `1-to-N` multiplexed pools, and flushing outbound buffers before blocking on a peer response (deadlock freedom).
- Dynamic lifecycle, monotonic `generation`/`epoch` fencing (anti-ABA), `k/N` partial-init reverse rollback, **Drain-Before-Free teardown** (`Stop -> Cancel -> Drain -> Free`), and narrow `unsafe` pointer/bounds logic.

**Skip formal verification when:**
- A type constraint or focused deterministic test already closes the risk cleanly.
- The uncertainty is purely physical/analog/thermal/RF timing or IEEE-754 hardware rounding (measure empirically or run CPU reference parity + crash-durability tests instead).

## 2. Tool Routing

| Bug Class | Primary Engine | Companion Skill |
| :--- | :--- | :--- |
| Bit-vectors, wrap-around, bounds, admission contracts, equivalence, guard precision | **Z3 SMT** (`z3_smt` MCP) | `smt-proof-z3` |
| Concurrent protocols, rollback/teardown interleavings, reorder/loss, deadlock & liveness | **TLA+ / TLC** (`run_tlc.py` / `tlc`) or Rust **`loom`** | `protocol-model-checking` |
| Bounded memory/panic/overflow/assertion safety directly on Rust or C code | **Kani** (Rust) / **CBMC** (C/C++) | `protocol-model-checking` |
| Multi-module layer DAG + Z3 + TLA+/TLC boundary audit gate | **Tri-Pillar Audit** | `arch-boundary-audit` |
| Unbounded inductive proofs or deep functional refinement | **Lean 4** (`bv_decide`) / **Verus** / **Frama-C** | Zero `sorry`/`admit` |

## 3. Canonical Proof Hygiene (Applies to All Formal Skills)

1. **Anti-vacuity first**: Prove preconditions are `SAT` with a concrete witness before trusting `(not property)` `UNSAT` (`check_vacuity=True`). Ban `sorry`, `admit`, `assume(false)`, and circular assumptions (`assume(P)` to prove `P`).
2. **Falsification pairing**: Pair every positive proof/model pass with a natural failing counterexample or a `1:1` mutated `*_Buggy*.cfg` that disables a real guard/invariant (ban trivial flag-to-error shortcuts like `IF guard THEN safe ELSE bad' = TRUE`).
3. **Executable source anchoring & anti-drift**: Parse constants, bit-widths, and guards directly from source (failing on `DRIFT`), bind claims to `file:line` spans, and validate cross-boundary contracts via shared fixtures instead of symmetric mocks. Tag unmeasured premises `[Unverified Environment Axiom]`.
4. **Fidelity & seam handoff**: Match execution topology (serialize shared-executor actors), enter through outermost wrappers, and record an explicit **Lower-Level Verifier Handoff** (`loom`, CBMC, sanitizer, CPU numerical parity, or crash-durability test) for every folded-out atomicity/abstraction seam.
5. **Fail-closed runners & retirement**: Gate runners must require every configured engine by default (degraded runs need an explicit flag and print `PARTIAL / UNVERIFIED`). Delete or update proofs immediately when contracts change, and turn every counterexample into a failing regression test asserting exact errors and conservation.

## 4. Reporting Format & Stop Conditions

Report plainly: **(1) Exact property**, **(2) Tool & bounds/scope**, **(3) Vacuity witness + source anchors/handoffs**, **(4) Verdict** (`PROVED`, `COUNTEREXAMPLE` with witness + `file:line`, or `UNKNOWN`), and **(5) Residual gaps**.

- **Out of boundary**: Discrete models cannot prove analog/SI/thermal physics, IEEE-754 rounding drift, silicon errata, or real-hardware timing.
- **Forbidden wrong defaults**: Never substitute toy Python sampling for missing solvers, skip vacuity checks, or narrow preconditions into tautologies.
- **Fail-closed stop**: Emit `[BLOCKED_MISSING_PREREQ]` / `PARTIAL / UNVERIFIED` when a solver or spec anchor is missing, or `[OUT_OF_BOUNDARY]` for unmeasured physical behavior.
