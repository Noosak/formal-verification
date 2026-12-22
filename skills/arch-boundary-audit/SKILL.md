---
name: arch-boundary-audit
description: >-
  Tri-pillar architectural boundary audit and visual verification review workflow
  combining structural dependency DAG checks, Z3 SMT invariant proofs with source
  constant anchoring, and TLA+/TLC concurrency model checking with mandatory paired
  mutation falsification (*_Buggy.cfg). Use ONLY for explicit architecture boundary
  audits, major multi-module or cross-layer refactors, establishing formal boundary
  gates, or generating visual verification review reports. Skip for routine bug
  fixes, single-file edits, or minor local features.
---

# Tri-Pillar Architectural Boundary Audit

Enforce verifiable architectural boundaries and non-vacuous formal proofs across multi-module or multi-repository codebases. Pair with `smt-proof-z3` and `protocol-model-checking` for solver syntax; this skill governs **boundary discipline, anti-drift anchoring, mutation falsification, and visual reporting**.

---

## 0. Proportionality Gate & Operating Modes (When to Run vs. Skip)

- **Mode A — Pre-Code Design Boundary Gate**: Run when designing a new subsystem, evolving cross-boundary contracts, or planning cross-layer refactors.
  - Prove proposed layer DAG, boundary/admission invariants (Z3), and lifecycle/rollback models (TLA+ with `_Buggy.cfg`) against the ADR/spec before coding.
  - Pair design proofs with controlled empirical checks on quantitative assumptions.
- **Mode B — Post-Implementation Audit Gate**: Run on explicit boundary audit requests, after major cross-layer refactors, or when updating formal gates anchored to exact `file:line` spans.
- **Skip** for routine single-file edits, trivial bug fixes, documentation tweaks, or isolated `[Exploratory]` research spikes (which only need train/eval isolation and numerical parity until promoted).

---

## 1. Pillar 1 — Structural Topology & Boundary Gate (DAG)

Turn boundary contracts into executable zero-violation checks across both atomic modules and composite layers:

1. **Strict One-Way Layering & Transitive Closure**: Define ordered tiers (`Upper -> Lower`, plus intra-layer sub-tiers) and reject upward or skip-layer edges across the **transitive closure** of public exports.
2. **Sibling Mutual Exclusion (`A ⊥ B`)**: Peer adapters, domain modules, or protocol frontends have zero direct or transitive cross-family imports.
3. **Core Purity, Transitive Config/ABI Hygiene & Zero-Leakage Contracts**:
   - Lower layers never import upper-layer roles or concrete adapters; upper layers never absorb internal pool partitioning or concrete runtime state machines.
   - Public interfaces never transitively pull raw global build-config macros or unguarded conditional ABI/layout fields.
4. **Intra-Node Cohesion, Anti-Umbrella & Anti-Collapsing**:
   - Reject catch-all umbrella interfaces/files (`*common*`, `*misc*`), horizontal multi-backend conditional monoliths (`1 backend <-> 1 dedicated unit` under a thin facade), domain parsers pushed into declarative composition roots, pass-through re-export laundering, and global mutable callback hooks.
   - Pair anti-monolith (`1 capability <-> 1 deep module`, `prod <= 800L`) with **anti-shallow-fragmentation**: extract large inline test suites rather than slicing a cohesive state machine into `<50L` micro-files, `pub(super)` field bags, or `>=8`-parameter pass-through helpers.
   - Enforce `1:1` Extract-and-Retire uniqueness (delete superseded copies across splits or lock unavoidable mirrors with compile-time equality asserts).
5. **Orthogonality, Compatibility & `1-to-N` Scaling Discipline**:
   - Keep control planes and fixed pre-allocated data-plane rings orthogonal (buffered reads + burst writes with mandatory `flush-before-idle`).
   - Declare explicit `1-to-N` execution topology (`Reactor(M)` or `BoundedPool(M)` + cached OS handles), banning unbounded `Theta(N)` thread-per-entity or per-op handle reopen.
   - Use `0-Hz` event-driven idle cancellation with symmetric R/W deadlines, and keep local monotonic clocks isolated from wall-clock jumps and unaligned remote clocks.
   - Forbid silent drops on discrete control channels, expose lock-free atomic boundary counters (`drops`, `rejects`, `timeouts`, `panics`), and preserve structured error taxonomies across IPC/FFI boundaries without silent discards.
   - Enforce **3-tier compatibility** (delete co-deployed internal shims; version/capability negotiation + fail-closed mismatch on decoupled IPC/wire peers; atomic headers on durable storage).
6. **Execution-Context, Teardown-Drain & Wrapper Completeness**:
   - Enforce transitive context compatibility (ISR/atomic/held-lock callers never reach blocking work) and `Stop -> Cancel -> Bounded Drain/Join -> Free` teardown ordering.
   - Require epoch fencing on reusable slots/handles, explicit wrapper forwarding, exhaustive variant dispatch, and `>= 1` production caller per defended hook.
7. **Artifact, Conditional-Profile, Diff-to-Gate & Scanner Soundness**:
   - Verify minimal-profile resolved dependency graphs exclude optional heavy/lower packages and keep minimal entrypoints/help consistent.
   - Assert negative separation between split deliverables (no aliased/hardlinked copies) and zero leftover debug artifacts.
   - Compile/run conditionally-guarded targets, non-default features, cross-target branches (or flag `[Unverified Target Branch]`), and modified build/audit scripts end-to-end.
   - Keep scanners sound: treat disjunctive test+production guards as production, tokenize literals safely, and scan root + sub-packages without permanent file exemptions.
   - Enforce 5 DAG anti-bypass checks:
     1. Private FFI encapsulation (e.g., private `mod ffi;` with zero raw FFI types/symbols leaked past public exports).
     2. Transitive isolation across layers and sibling families (no re-export or path-import laundering).
     3. Non-empty parsed edges assertion (fail closed if scanning yields 0 edges).
     4. Strict test/production separation.
     5. Negative self-tests injecting forbidden edges that must fail the checker.
8. **Global Acyclicity Proof**: Verify topological rank ordering (`order(u) > order(v)` for every `u -> v`) via DAG checker and/or Z3 proof.

---

## 2. Pillar 2 — Invariant, Bounds & Contract Gate (Z3 SMT)

Verify the following discrete arithmetic and contract properties:
- Monotonic deadline/wrap safety (local monotonic clocks isolated from wall-clock/remote domains), ingress `offset + len` bounds, and codec equivalence.
- Admission (`Advertised(s) => Admissible(s)` across negotiated granularities), two-sided guard exactness, idempotent triggers, hysteresis (`enter != exit`), and `RetryBudget`.
- Note: proving `N * max_payload` buffer arithmetic alone does **not** prove `1-to-N` scalability when threads, OS handles, or idle poll timers grow as `Theta(N)`.

1. **Exact Machine & Multi-Regime Semantics**: Match implementation `QF_BV` bit-widths and signedness (ban unbounded `Int`/`QF_LIA` for fixed-width unsigned math, narrowing casts, or multi-byte tail bounds); hand off IEEE-754/quantized/SIMD/accelerator arithmetic to cross-backend CPU reference parity and `NaN`/`Inf`/subnormal poison tests.
2. **Mandatory Non-Vacuity, Anti-Circularity & Polarity Audit**: Run `check_vacuity=True` (with SAT witness) via `prove_property` / `prove_batch`, ban circular assumptions (`assume(ops <= limit)` when proving `ops <= limit`), and check implication polarity (`A => B` vs `B => A`).
3. **Executable Source Extraction & Shared Fixtures**: In Mode B, parse constants, bit-widths, and guards directly from code (failing on `DRIFT`), bind exact `file:line` spans, and test cross-boundary contracts via shared artifacts rather than symmetric mocks.

---

## 3. Pillar 3 — Concurrent State-Machine & Mutation Gate (TLA+ / TLC)

Verify safety (`TypeOK`, disjoint ownership, epoch/generation fencing against stale ABA callbacks, `k/N` partial-init rollback, **Drain-Before-Free teardown** without freeing while workers/callbacks remain active, lossless control vs. counted lossy rings, capability-mismatch safety) and fairness-guarded liveness under recurrent faults:

1. **Mandatory `1:1` Paired `_Buggy.cfg` Falsification**: Pair every `Enable*`/`Fix*` defense toggle `1:1` with a `*_Buggy*.cfg` run (`Enable* = FALSE`) failing naturally on the exact target invariant (zero Flag-Echo mutations `IF guard THEN safe ELSE bad' = TRUE`).
2. **Static Unreferenced-Action, `1:1` Toggle, Coverage & Caller Audit**:
   - Run `run_tlc.py` to enforce bounded `--timeout-sec`, `-coverage 1` with 0 dead actions, static `1:1` `Enable*`/`Fix*` toggle mutation coverage, and static transitive reachability from `Spec`/`Next`.
   - Verify `>= 1` non-test production caller per defended hook with no self-clobbering overwrite.

---

## 4. Modeling Fidelity Gate (Preventing Unfaithful Models)

Apply these five calibration rules to every SMT or TLA+ model:

1. **Atomicity, Topology & Outer-Entry Fidelity**:
   - Split across lock releases, non-atomic read-check-write, non-atomic multi-variable publication, async/IO hops, state-commit vs. notification, multi-step `k/N` init vs. reverse rollback, and timeout/cancel/error paths.
   - Serialize co-hosted actors sharing an executor/lock, route via outermost wrappers, and model loss/reorder/partial failure.
2. **Hostile Environment & Assumption Ledger with Lower-Level Handoff**:
   - Model adversarial recurrent faults (reorder, duplicate, loss, ABA, cancel, crash/restart, unknown/mismatched wire capabilities); never add `SF` purely to force green liveness.
   - Log every excluded fault, fairness premise, or folded-out `atomicity`/`abstraction` detail in `assumptions[]` with `file:line`/contract backing.
   - Pair each logged assumption with an explicit **Lower-Level Verifier Handoff** (`loom`/CBMC/sanitizer/parity/durability/targeted test).
3. **Small-Scope Minimums & Dynamic Lifecycle**: Use `>= 2` actors, `>= 3` epochs for ABA, `C >= 2` with `>= C + 1` requests for exhaustion/eviction, exact `QF_BV` widths, and interleaved dynamic lifecycle transitions (`Create/Open`, `Destroy/Close`, `Reconfigure`) rather than static `Init`.
4. **Five-Way Fidelity Calibration**:
   - Zero dead/unreferenced actions + reachable positive/recovery milestones + `>= 1` production caller;
   - `1:1` anti-Flag-Echo `_Buggy.cfg` kills + manual trace plausibility check against real code (`plausibility_checked: true`);
   - Bidirectional traceability (`action_anchors[]` forward AND reverse code-to-model entry audit); attach `symbol`/`match` (or `path:line#<symbol_or_snippet>`) on `action_anchors[]`, `smt_proofs[].anchors`, and `assumptions[].evidence` so shifted line numbers outside the `±3`-line window trigger `Drift` instead of silently passing;
   - Two-sided necessary-and-sufficient guard exactness + `Advertised(s) => Admissible(s)` over shared fixtures;
   - Optional deterministic trace replay tests asserting exact error variants and end-of-test conservation.
5. **Red-Flag Veto**: Reject models failing any rule above; see [references/audit-templates.md](./references/audit-templates.md).

---

## 5. Visual Review Deliverable (Zero-Dependency HTML + Bundle)

1. Build `audit-bundle.json` per [references/audit-templates.md](./references/audit-templates.md) using `scripts/run_tlc.py` or `scripts/collect_tlc_results.py` (both fail-closed by default and preserve prior `plausibility_checked: true` across unchanged killed mutations unless `--reset-plausibility` is passed).
2. Validate and render with `scripts/render_audit_report.py` (`--repo-root` + `--reject-abs-paths`; returns `0` only on `Gate=PASSED`, `2` on `Gate=ATTENTION` unless `--allow-fail`):
   ```bash
   python "<skill_dir>/scripts/render_audit_report.py" \
     --input "<path>/audit-bundle.json" \
     --output "<path>/audit-report.html" \
     --repo-root "<repo_root>" \
     --reject-abs-paths
   ```
   (Malformed or line-less anchors and missing `handoff` fields on `atomicity`/`abstraction` assumptions now fail closed.)

---

## 6. Change Closure Discipline

- **Default 3-Stage Remediation Closure**: When an audit surfaces multi-tier defects, remediate strictly in order (by severity within each stage):
  1. **Stage 1 — Evaluation & Gate Benchmark**: Fix and calibrate DAG/Z3/TLA+ harnesses and drift checks first so subsequent edits face trustworthy gates.
  2. **Stage 2 — Foundational Substrate**: Repair and seal lower-layer substrate modules second to lock shared invariants, bounds, and contracts.
  3. **Stage 3 — Business & Consumer Alignment**: Align upper business and consumer modules last against the calibrated gates and sealed substrate.
- **Post-Audit Re-Verification & Stale-Proof Retirement**: Whenever follow-up edits alter anchored bounds, guards, or contracts, re-verify affected proofs/tests or retire superseded checks immediately.
- **No Silent Degradation & Fail-Closed Gates**: Automated gate runners require all configured pillars by default (`PARTIAL / UNVERIFIED` on opt-out, never `PASSED`).
- **Complete Diffusion & Empirical Disclosure**: Disclose empirical boundary regimes exercised, `[Unverified Modified Target]` / `[Unverified Target Branch]` gaps, and exact verification counts alongside clickable links to the HTML report and code spans.

## Boundary & Stop Conditions

- **Out of boundary**: Audits structural DAG, discrete Z3 invariants, and bounded TLA+ models; does not certify runtime throughput, latency ceilings, or physical board/EMI behavior.
- **Forbidden wrong defaults**: Never pass `--allow-fail` to mask `Gate=ATTENTION`, add production files to `DEFAULT_ALLOW_PATHS`, or set `plausibility_checked: true` without manually inspecting the counterexample trace.
- **Fail-closed stop**: Report `Gate=ATTENTION` or `PARTIAL / UNVERIFIED` (`[BLOCKED_MISSING_PREREQ]`) when any pillar or mutation engine is missing or skipped.
