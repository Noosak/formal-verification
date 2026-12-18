---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded design and code (pre-code design boundary and admission-contract proofs, selecting between Z3 SMT proofs, TLA+/TLC model checking, Rust Kani/Loom, C CBMC, and Lean 4; preventing vacuous proofs; and mapping counterexamples back to specs, source code, and regression tests). Use before writing code on high-risk designs or when proving invariants, verifying protocol/concurrency safety, checking arithmetic/bitfield equivalence, or validating state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — **highest ROI is before writing implementation code**, catching design-level boundary, invariant, and concurrency flaws while changes remain cheap.

## 0. Pre-Code Design-Time Verification (Prove Before Implementing)

Before expanding implementation code on a new subsystem, protocol, state machine, or cross-layer refactor:
1. **Boundary contract coherence (`Advertised(s) => Admissible(s)`)**:
   - Prove exported guarantees (concurrency limits, frame bounds, alignment, readiness queries) hold unconditionally across **all** supported/negotiated runtime granularities (quantified over block, packet, page, or word sizes — never one default).
   - Consolidate duplicate wrappers, codecs, or formulas into one canonical decision source across both parallel tracks and single-track splits (`Extract-and-Retire`, locking unavoidable cross-layer mirrors with compile-time equality asserts) instead of proving copies.
2. **Falsify the abstract design upfront**: Encode bounds/wrap/guard invariants in Z3 and ownership, partial-init rollback, capability-negotiation, and cancellation interleavings in TLA+ directly from the ADR/spec before writing code.
3. **Separate discrete formal models from runtime/physical execution**: Discrete proofs verify logic, bit-vectors, and step models; pair them with empirical checks, **Cross-Backend Numerical Parity & `NaN`/`Inf`/Subnormal Poison Isolation**, and **Crash-Consistent Durable Storage** checks (`write-temp -> fsync -> atomic rename` or A/B slots + integrity headers) whenever code touches those boundaries.

## 1. Decide whether formal verification earns its cost

**High ROI targets (verify these):**
- Boundary & admission contracts (`Advertised(s) => Admissible(s)` across reachable internal states).
- Modular arithmetic & wrap-around (sequence numbers, sliding windows, deadlines, ring-buffer indices).
- Guard precision & stability: two-sided necessary-and-sufficient guard exactness, idempotent trigger consumption, monotonic `RetryBudget` (single retry owner per causal chain), and hysteresis (`enter != exit`) on adaptive mode switches.
- Decoupled cross-process / host-firmware capability & version negotiation (unknown-field/TLV handling and fail-closed version mismatches).
- Bitfield codecs, parser bounds, and optimization equivalence (`old_fn == new_fn`).
- Lifecycle & concurrent interleavings: dynamic create/open/destroy/reconfigure, `k/N` partial-init reverse rollback without clobbering active siblings, borrow/return ownership, packet loss/reorder/duplication, and deadlock/livelock freedom.
- Narrow `unsafe` Rust or C pointer/bounds logic.

**Skip formal verification when:**
- A type constraint or focused deterministic test already closes the risk cleanly.
- The uncertainty is purely external OS/hardware timing or physical environment behavior (measure empirically instead).

## 2. Pick the right tool for the bug class

| Problem class | Best engine | Companion skill |
| :--- | :--- | :--- |
| Bit-vectors, wrap-around, bounds, admission contracts, codec/optimization equivalence, two-sided guard precision | **Z3 SMT** (`z3_smt` MCP — ready immediately) | `smt-proof-z3` |
| Concurrent protocols, partial-init rollback, negotiation races, packet loss/reorder, deadlock & liveness | **TLA+ / TLC** (`tlc` / `run_tlc.py`) or Rust **`loom`** | `protocol-model-checking` |
| Bounded memory/panic/overflow/assertion safety directly on real Rust or C code | **Kani** (Rust) / **CBMC** (C/C++) | `protocol-model-checking` |
| Unbounded inductive proofs, algebraic theorems, or deep functional refinement | **Lean 4** (`bv_decide`) / **Verus** / **Frama-C** | Document assumptions & zero `sorry`/`admit` |

## 3. Non-negotiable proof hygiene

1. **Anti-vacuity first**: Prove assumptions are `SAT` with a concrete witness before trusting `(not property)` `UNSAT` (`z3_smt`'s `prove_property` enforces this automatically).
2. **Zero hidden axioms or escape hatches**: Never leave `sorry`, `admit`, `assume(false)`, or unstated domain narrowing.
3. **Executable source anchoring & fail-closed runners**:
   - Tag unmeasured external assumptions `[Unverified Environment Axiom]`.
   - Parse source constants, bit-widths, and guards directly from code (failing on `DRIFT`) and anchor invariants/actions to exact `file:line` spans; test cross-boundary contracts via shared artifacts rather than symmetric mocks.
   - Gate runners MUST require every configured engine by default and fail non-zero if any required solver or binding is absent (degraded runs require an explicit flag and print `PARTIAL / UNVERIFIED`).
4. **Topology, outer-entry & lifecycle fidelity (`code <-> model`)**: Serialize co-hosted work sharing one executor/lock, enter through outermost wrappers, model completion-dependent partial failures and partial-init `k/N` reverse rollback, and reverse-enumerate all production paths touching protected state.
5. **Necessary-and-sufficient guard exactness & `1:1` mutations**: Bind guards to exact code boolean predicates, verify implication polarity (`A => B` vs `B => A`), and pair every `Enable*`/`Fix*` defense toggle `1:1` with a natural `*_Buggy.cfg` mutation.
6. **Abstraction-seam handoff, stale-proof retirement & falsifiable test correspondence**:
   - Record an explicit **Lower-Level Verifier Handoff** for every folded-out `atomicity` or `abstraction` detail (`loom`, CBMC, sanitizer, numerical parity, or durability check).
   - Delete or update proofs anchored to superseded contracts immediately.
   - Translate counterexamples into failing regression tests asserting exact error variants/codes and resource conservation before fixing.

## 4. Reporting format

Always state plainly:
- **Exact property verified** (math/logic + plain summary)
- **Tool & scope** (e.g., Z3 `QF_BV` over 32-bit unsigned values; TLC `N=3`, `W=2`)
- **Vacuity & assumption check** (SAT witness + code/contract anchors and handoffs)
- **Result** (`PROVED`, `COUNTEREXAMPLE` with concrete witness + `file:line`, or `UNKNOWN`/timeout)
- **Residual gap** (unmodeled boundaries, lower-level handoffs, or boundary regimes not reached by tests)
