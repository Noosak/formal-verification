---
name: formal-verification
description: "Formal verification routing and proof-hygiene methodology for systems, protocol, and embedded design and code (pre-code boundary/admission proofs, Z3 SMT, TLA+/TLC, Kani/Loom, CBMC, Lean 4; slot/handle epoch fencing, drain-before-free teardown, monotonic vs. cross-domain timebases, capability negotiation, and queue/ring backpressure). Use before coding high-risk boundaries or when changing invariants, timers, fencing, teardown, or state machines."
---

# Formal Verification Methodology

Use formal methods selectively where exhaustive proof beats sampling — **highest ROI is before writing implementation code**, catching design-level boundary, invariant, and concurrency flaws while changes remain cheap.

## 0. Pre-Code Design-Time Verification (Prove Before Implementing)

Before expanding implementation code on a new subsystem, protocol, state machine, or cross-layer refactor:
1. **Boundary contract coherence (`Advertised(s) => Admissible(s)`)**:
   - Prove exported guarantees (concurrency limits, frame bounds, alignment, readiness queries) hold unconditionally across **all** supported/negotiated runtime granularities (quantified over block, packet, page, or word sizes — never one default).
   - Consolidate duplicate wrappers, codecs, or formulas into one canonical decision source across both parallel tracks and single-track splits (`Extract-and-Retire`, locking unavoidable cross-layer mirrors with compile-time equality asserts) instead of proving copies.
2. **Falsify the abstract design upfront**: Encode bounds/wrap/guard invariants in Z3 and ownership, partial-init rollback, capability-negotiation, and cancellation interleavings in TLA+ directly from the ADR/spec before writing code.
3. **Separate discrete formal models from runtime/physical execution**:
   - Discrete proofs verify logic, bit-vectors, and step models; pair them with empirical checks whenever code touches runtime or physical boundaries.
   - Add **Cross-Backend Numerical Parity & `NaN`/`Inf`/Subnormal Poison Isolation** and **Crash-Consistent Durable Storage** checks (`write-temp -> fsync -> atomic rename` or A/B slots + integrity headers) on those boundaries.

## 1. Decide whether formal verification earns its cost

**High ROI targets (verify these):**
- Boundary & admission contracts (`Advertised(s) => Admissible(s)` across reachable internal states).
- Modular arithmetic & monotonic timebase hygiene (sequence numbers, sliding windows, deadlines, ring indices; keeping local monotonic timers isolated from wall-clock jumps and raw cross-clock timestamp subtraction).
- Guard precision & stability: two-sided necessary-and-sufficient guard exactness, idempotent trigger consumption, monotonic `RetryBudget`, and hysteresis (`enter != exit`) on adaptive mode switches.
- Decoupled cross-process / host-firmware capability & version negotiation (unknown-field/TLV handling and fail-closed version mismatches).
- Lossless vs. lossy backpressure contracts: zero silent drops on discrete reliable control channels, plus monotonic discontinuity/drop counter invariants on lossy stream rings.
- `1-to-N` multiplexed pool scheduling (`N > M` entities over `M` workers without starvation or unbounded spawn) and buffered-write `flush-before-wait` liveness (zero stranded reply bytes before blocking `select`/`recv`).
- Bitfield codecs, parser bounds (`offset + len` wrap freedom), and optimization equivalence (`old_fn == new_fn`).
- Lifecycle, fencing & concurrent interleavings: dynamic create/open/destroy/reconfigure, monotonic `generation`/`epoch` fencing against stale callbacks/ABA, `k/N` partial-init reverse rollback without sibling clobber, **Drain-Before-Free teardown ordering** (`Stop -> Cancel -> Drain -> Free`), packet loss/reorder/duplication, and deadlock/livelock freedom.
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

## Boundary & Stop Conditions

- **Out of boundary**: Analog/SI/thermal physics, IEEE-754 rounding drift, silicon errata, and real-hardware timing cannot be proved by discrete formal models; hand those to empirical measurement or native solvers.
- **Forbidden wrong defaults**: Never replace missing solvers with toy Python checks, omit `check_vacuity=True`, or narrow preconditions into tautologies to force a green proof.
- **Fail-closed stop**: When a required solver, spec anchor, or hardware measurement is absent, stop that proof step and emit `[BLOCKED_MISSING_PREREQ]` / `PARTIAL / UNVERIFIED`, `[OUT_OF_BOUNDARY]`, or `[ESCALATE_TO_PLANNER]`.
