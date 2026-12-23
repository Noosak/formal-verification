---
name: arch-boundary-audit
description: "Tri-pillar architectural boundary audit combining structural dependency DAG checks, Z3 SMT invariant proofs with source constant anchoring, and TLA+/TLC concurrency model checking with mandatory paired *_Buggy.cfg mutation falsification. Use for explicit boundary audits, major cross-layer refactors, or formal boundary gates. Skip for routine bug fixes or single-file edits."
---

# Tri-Pillar Architectural Boundary Audit

Enforce verifiable architectural boundaries and non-vacuous formal proofs across multi-module or multi-repository codebases. Pair with `smt-proof-z3` and `protocol-model-checking` for solver syntax; use `scripts/run_tlc.py` (or native `tlc`/`sany`) for TLC execution.

## 0. Proportionality Gate & Operating Modes

- **Mode A — Pre-Code Design Boundary Gate**: Prove proposed layer DAG, boundary/admission invariants (Z3), and lifecycle/rollback models (TLA+ with `*_Buggy.cfg`) against the ADR/spec before coding; pair with controlled empirical checks on quantitative assumptions.
- **Mode B — Post-Implementation Audit Gate**: Run on explicit boundary audits, major cross-layer refactors, or when updating formal checks anchored to exact `file:line` spans.
- **Skip** for routine single-file edits, trivial bug fixes, docs tweaks, or isolated `[Exploratory]` spikes (which need only input/split isolation and numerical parity until promoted).

## 1. Pillar 1 — Structural Topology & Boundary Gate (DAG)

1. **Strict One-Way Layering & Transitive Closure**: Define ordered tiers (`Upper -> Lower`, plus intra-layer sub-tiers) and reject upward or skip-layer edges across the **transitive closure** of public exports.
2. **Sibling Mutual Exclusion (`A ⊥ B`)**: Peer adapters, domain modules, or protocol frontends have zero direct or transitive cross-family imports.
3. **Core Purity, Transitive Config/ABI Hygiene & Zero-Leakage Contracts**:
   - Lower layers never import upper-layer roles or concrete adapters; upper layers never absorb internal pool partitioning or concrete runtime state machines.
   - Public interfaces never transitively pull raw global build-config macros or unguarded conditional ABI/layout fields.
4. **Intra-Node Cohesion, Anti-Umbrella & Anti-Collapsing**:
   - Reject catch-all umbrella files (`*common*`, `*misc*`), horizontal multi-backend conditional monoliths (`1 backend <-> 1 file` behind a thin facade), domain parsers inside composition roots, pass-through re-export laundering, and global mutable callback hooks.
   - Keep `1 capability <-> 1 deep module`; extract large inline test suites rather than chopping cohesive state machines into `<50L` micro-files, `pub(super)` field bags, or `>=8`-parameter helpers.
   - Enforce `1:1` Extract-and-Retire uniqueness (delete superseded copies or lock unavoidable mirrors with compile-time equality asserts).
5. **Orthogonality, Compatibility & `1-to-N` Scaling Discipline**:
   - Separate control planes from pre-allocated data-plane rings (buffered reads + burst writes with `flush-before-idle`).
   - Declare explicit `1-to-N` execution topology (`Reactor(M)` or `BoundedPool(M)` + cached OS handles); ban unbounded `Theta(N)` thread-per-entity or per-op handle reopen.
   - Use `0-Hz` event-driven idle cancellation with symmetric R/W deadlines, isolated local monotonic clocks, lossless discrete control channels, atomic boundary counters (`drops`, `rejects`, `timeouts`, `panics`), and typed error classes across IPC/FFI boundaries.
   - Enforce **3-tier compatibility** (delete co-deployed internal shims; version/capability negotiation + fail-closed mismatch on rolling IPC/wire peers; atomic headers on durable storage).
6. **Execution-Context, Teardown-Drain & Wrapper Completeness**:
   - Enforce transitive context compatibility (ISR/atomic/held-lock callers never reach blocking work) and `Stop -> Cancel -> Bounded Drain/Join -> Free` teardown ordering.
   - Require epoch fencing on reusable slots/handles, explicit wrapper forwarding, exhaustive variant dispatch, and `>= 1` production caller per defended hook.
7. **5 DAG Anti-Bypass Checks**:
   1. Private FFI encapsulation (no raw FFI types/symbols leaked past public exports).
   2. Transitive isolation across layers and sibling families (no re-export or path-import laundering).
   3. Non-empty parsed edges assertion (fail closed if scanning yields `0` edges).
   4. Strict test/production separation (disjunctive test+prod guards treated as production).
   5. Negative self-tests injecting forbidden edges that must fail the checker.
8. **Global Acyclicity Proof**: Verify topological rank ordering (`order(u) > order(v)` for every `u -> v`) via DAG check and/or Z3 proof.

## 2. Pillar 2 — Invariant, Bounds & Contract Gate (Z3 SMT)

- Verify monotonic deadline/wrap safety, ingress `offset + len` bounds, codec equivalence, admission (`Advertised(s) => Admissible(s)` across all negotiated granularities), two-sided guard exactness, idempotent triggers, hysteresis (`enter != exit`), and `RetryBudget`.
- Note: proving `N * max_payload` buffer arithmetic alone does **not** prove `1-to-N` scalability when threads, OS handles, or idle poll timers grow as `Theta(N)`.
1. **Exact Machine & Multi-Regime Semantics**: Match implementation `QF_BV` bit-widths and signedness; hand off IEEE-754, quantized, SIMD, and accelerator arithmetic to cross-backend CPU reference parity and `NaN`, `Inf`, or subnormal poison tests.
2. **Non-Vacuity, Anti-Circularity & Polarity**: Run `check_vacuity=True` (with SAT witness) via `prove_property` / `prove_batch`, ban circular assumptions (`assume(ops <= limit)` when proving `ops <= limit`), and check implication polarity (`A => B` vs `B => A`).
3. **Source Extraction & Shared Fixtures**: Parse constants, bit-widths, and guards directly from code (failing on `DRIFT`), bind exact `file:line` spans, and test cross-boundary contracts via shared artifacts rather than symmetric mocks.

## 3. Pillar 3 — Concurrent State-Machine & Mutation Gate (TLA+ / TLC)

Verify safety (`TypeOK`, disjoint ownership, epoch/generation fencing against stale ABA callbacks, `k/N` partial-init rollback, **Drain-Before-Free teardown**, lossless control vs. counted lossy rings, capability-mismatch safety) and fairness-guarded liveness under recurrent faults:
1. **Mandatory `1:1` Paired `_Buggy.cfg` Falsification**: Pair every `Enable*`/`Fix*` defense toggle `1:1` with a `*_Buggy*.cfg` run (`Enable* = FALSE`) failing naturally on the exact target invariant (zero Flag-Echo mutations `IF guard THEN safe ELSE bad' = TRUE`).
2. **Execution via `scripts/run_tlc.py` (or native `tlc`)**:
   ```bash
   python3 "<skill_dir>/scripts/run_tlc.py" --spec Spec.tla --config Spec.cfg
   ```
   Enforces `SANY` pass, `distinct_states > 0`, `-coverage 1` with `0` dead actions, and parallel `*_Buggy*.cfg` mutation kills. Confirm `>= 1` non-test production caller per defended hook with no self-clobbering overwrite.

## 4. Modeling Fidelity Gate (Five Calibration Rules)

1. **Atomicity, Topology & Outer-Entry Fidelity**: Split across lock releases, non-atomic read-check-write, multi-variable publication, async/IO hops, `k/N` init vs. reverse rollback, and timeout/cancel/error paths; serialize co-hosted actors sharing one executor/lock; route through outermost wrappers.
2. **Hostile Environment & Assumption Ledger**:
   - Model adversarial recurrent faults (reorder, duplicate, loss, ABA, cancel, crash/restart, unknown wire capabilities).
   - Log excluded faults/fairness/folded-out `atomicity` or `abstraction` details with `file:line` backing and lower-level verifier handoffs (`loom`/CBMC/sanitizer/parity/durability).
3. **Small-Scope Minimums & Dynamic Lifecycle**: Use `>= 2` actors, `>= 3` epochs for ABA, `C >= 2` with `>= C + 1` requests for exhaustion/eviction, exact `QF_BV` widths, and interleaved `Create/Open`, `Destroy/Close`, `Reconfigure` transitions.
4. **Five-Way Fidelity Calibration**: Zero dead actions + reachable recovery milestones + `>= 1` prod caller; `1:1` anti-Flag-Echo `_Buggy.cfg` kills + manual trace plausibility check; bidirectional traceability (`model <-> code`); two-sided guard exactness + `Advertised(s) => Admissible(s)`; optional deterministic trace replay tests.
5. **Red-Flag Veto**: Reject models failing any rule above; see [references/audit-templates.md](./references/audit-templates.md).

## Boundary & Stop Conditions

- **Out of boundary**: Discrete DAG, Z3 invariants, and bounded TLA+ models do not certify runtime throughput, latency ceilings, or physical board/EMI behavior.
- **Forbidden wrong defaults**: Never ignore `0`-edge scans, substitute unbounded `Int` for wrapping bit-vectors, write Flag-Echo mutations, or claim a model passed without running `run_tlc.py` / native `tlc`.
- **Fail-closed stop**: Emit `[BLOCKED_MISSING_PREREQ]` when any solver is absent, or `[OUT_OF_BOUNDARY]` for unmeasured runtime/physical properties.
