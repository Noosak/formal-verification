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

Enforce consistent architectural boundaries and non-vacuous formal verification across
any multi-module or multi-repository codebase without relying on prose-only reviews.

Pair this skill with `smt-proof-z3` and `protocol-model-checking` for low-level solver
syntax; this skill governs the **system-level audit loop, boundary discipline,
anti-drift anchoring, mutation falsification, and visual review output**.

---

## 0. Proportionality Gate & Operating Modes (When to Run vs. Skip)

- **Mode A — Pre-Code Design Boundary Gate (Before Implementation)**: Run when abstracting a new subsystem, evolving a wire/memory contract, or planning a cross-layer refactor. Verify proposed layer topology, contract-to-capacity invariants (Z3), and abstract concurrency/lifecycle models (TLA+ with `_Buggy.cfg`) against the design spec / ADR *before* writing code, paired with minimal empirical checks for any quantitative assumptions.
- **Mode B — Post-Implementation Audit Gate**: Run when the user explicitly requests an architecture/boundary audit or visual verification report, after major cross-layer refactors, or when establishing/updating formal boundary gates anchored to exact `file:line` spans.
- **Skip** for routine single-file edits, trivial bug fixes, documentation tweaks, or local changes that do not cross module/layer boundaries or alter verified invariants.

---

## 1. Pillar 1 — Structural Topology & Boundary Gate (DAG)

Turn architectural boundaries into executable, zero-violation checks rather than informal conventions (applying equally to atomic functional modules and composite architectural layers):

1. **Strict One-Way Layering**: Define ordered tiers (`Upper → Lower`, plus optional intra-layer micro-tiers `Y2 → Y1 → Y0`). Reject every upward or skip-layer edge.
2. **Sibling Mutual Exclusion (`A ⊥ B`)**: Independent peer families (e.g., pluggable adapters, domain modules, or protocol frontends) must have zero cross-family imports.
3. **Core Purity & Zero-Leakage Contracts**: Lower and core layers must never import upper-layer presentation semantics, concrete external adapters, or deployment-specific glue; conversely, upper/protocol layers must never absorb lower-layer allocator splits, memory-tier credit workarounds, or vendor-SDK state machines. Shared arbitration/coordination layers operate on opaque tokens rather than naming concrete upper-layer roles.
4. **Data-Plane, Control-Loop & Execution-Plane Orthogonality**: Verify discrete message/slot planes (fixed-capacity pools, selective retry) and continuous FIFO stream planes (ring buffers) stay cleanly separated; verify coupled closed-loop controllers (drift tracking, rate adaptation, backlog drain, timeout/trim breakers) each own a distinct disturbance class without fighting; and verify real-time I/O threads execute zero blocking disk/RPC/synchronous-device calls or blind fixed-interval polling sleeps on hot paths. Verify no layer is deformed to work around a bottleneck owned by an adjacent layer.
5. **Artifact / Build Hygiene (When Applicable)**: If the project defines distinct build profiles, feature gates, or restricted artifacts (e.g., stripped/sandbox/release builds), assert forbidden symbols or packages are absent from the built artifact.
6. **Global Acyclicity Proof**: For complex multi-module or multi-repo graphs, verify global topological acyclicity via a deterministic DAG script and/or Z3 ordering proof (`order(u) > order(v)` for every directed dependency `u → v`).

---

## 2. Pillar 2 — Invariant, Bounds & Resource-Matrix Gate (Z3 SMT)

For arithmetic, layout, encoding, contract-capacity, queueing-rate, and exclusivity invariants that span architectural boundaries (wrap-around, guaranteed capacity `pool_bytes >= W * F`, Little's-Law tier ceilings $W_{\max}(k) = N \cdot T_k$, periodic-disturbance net progress, single-charge backoff accounting, header/slice bounds, token/ID bijections, resource conflict matrices):

1. **Exact Machine Semantics**: Encode fixed-width bit-vectors (`QF_BV`) matching the implementation's actual integer widths and signedness.
2. **Mandatory Non-Vacuity**: Always run with `check_vacuity=True` (verify assumptions are `SAT` with a concrete `vacuity_witness` before proving `(not property)` is `UNSAT`). Use `prove_batch` when verifying multiple independent boundary lemmas in one round-trip.
3. **Anti-Drift Anchoring**: In **Mode A (Pre-Code)**, anchor every constant, bound, and capacity contract to its design spec / ADR section; in **Mode B (Post-Implementation)**, every proved constant, struct size, enum bound, or threshold MUST cite exact `file:line` anchors in the real source code. If a refactor changes an anchored constant or enum, flag `DRIFT` until the proof is re-verified.

---

## 3. Pillar 3 — Concurrent State-Machine & Mutation Gate (TLA+ / TLC)

For stateful lifecycles crossing concurrency, async, actor, or repository boundaries
(ownership conservation, generation/epoch invalidation, fail-closed policy transitions,
reconfiguration/teardown liveness):

1. **Exhaustive Safety + Liveness**: Check crisp safety invariants (`TypeOK`, disjoint
   ownership, conservation, no stale-generation corruption) and fairness-guarded
   liveness (`<>` convergence / no permanent starvation or deadlock).
2. **Mandatory Paired Mutation Falsification (`*_Buggy.cfg`)**:
   - Every critical TLA+ spec MUST include a boolean defense switch (e.g.,
     `EnableDefenseGuard`) with two configs:
     - `Spec.cfg` (`EnableDefenseGuard = TRUE`) → **MUST PASS** exhaustively.
     - `Spec_Buggy.cfg` (`EnableDefenseGuard = FALSE`) → **MUST FAIL** on the exact
       target invariant.
   - A positive `PASS` without a verified `_Buggy.cfg` kill is considered incomplete
     against vacuity.
3. **Action Coverage Audit**: Run TLC with `-coverage 1` (or equivalent) and inspect
   action hit counts. Any action hit `0` times indicates an overly tight guard or dead
   branch and MUST be investigated.

---

## 4. Modeling Fidelity Gate (Preventing Unfaithful Models)

A green solver run proves nothing if the model is over-constrained (hiding real bugs)
or under-constrained (emitting impossible counterexamples). Apply these five rules
while constructing and reviewing any SMT or TLA+ model:

1. **Atomicity Split Discipline**: Never merge multi-step code into one atomic TLA+
   action across a real preemption or observation boundary. Always split across lock
   releases, non-atomic read-check-write sequences, async/IO/message hops,
   state-update vs. external-notification boundaries, and timeout/cancel/error paths.
   Prune irrelevant payload bytes or apply `SYMMETRY` to control state explosion—never
   collapse concurrency boundaries.
2. **Hostile Environment, Periodic Jitter & Hardware-Axiom Ledger**: Outside the verified module, default to non-deterministic faults (reordering, duplication, loss, stale delivery/ABA, re-entry, cancellation, crash/restart) AND bounded-period mild disturbances (to expose hard-reset recovery lockouts hidden by untimed `WF`). Every excluded fault, atomicity claim, fairness assumption (`WF`/`SF`), or **external hardware/sensor/telemetry scale assumption** (e.g., relative vs. absolute signal units, minimum hardware packet/MTU floor, auxiliary background traffic rate) MUST be logged in an explicit **Assumption Ledger** anchored to `file:line` or an empirical hardware capture. Never add `SF` to external or fallible actions just to make liveness pass; unverified hardware axioms or unbacked assumptions count as reviewable blind spots.
3. **Small-Scope Minimums**: Never use toy bounds that make the bug class mathematically
   unconstructible: use `>= 2` concurrent actors for races, `>= 3` epochs/states for
   ABA or stale-token re-entry, capacity `C >= 2` with `>= C + 1` requests for
   exhaustion/eviction/wrap, and exact `QF_BV` bit-widths (never unbounded `Int`) for
   fixed-width machine arithmetic in Z3.
4. **Four-Way Fidelity Calibration**:
   - **Reachability Witness**: Beyond 0 dead actions (`-coverage 1`), verify key
     positive and recovery milestones are actually reachable (e.g., temporary negated
     milestone check) so safety isn't trivially satisfied by idling.
   - **Counterexample Plausibility Audit**: Inspect every `_Buggy.cfg` trace step
     against real source code. An impossible step means the model is under-constrained;
     inability to reproduce a known real bug class means the model is over-constrained.
   - **Action-to-Code Traceability**: Map each TLA+ `Action` and key state variable to
     its `file:line` span and lock/async boundary so code edits surface as `DRIFT`.
   - **Trace Conformance (High-Risk Paths)**: Optionally replay representative TLC
     traces as deterministic unit tests against the real implementation.
5. **Red-Flag Veto**: Reject models built around a patch instead of the underlying
   interaction, super-atomic transitions, tautological invariants (`TypeOK`-only),
   unbacked guards/`SF`, or `N=1` bounds. See
   [references/audit-templates.md](./references/audit-templates.md) for checklists.

---

## 5. Visual Review Deliverable (Zero-Dependency HTML + Bundle)

When producing an audit review for humans (especially after major refactors or
full-system audits), assemble a standardized JSON evidence bundle and render a
self-contained interactive HTML report using the bundled helper script:

1. Construct `audit-bundle.json` following the schema in
   [references/audit-templates.md](./references/audit-templates.md) (layers, nodes,
   edges + violations, SMT theorems + SAT witnesses + source anchors, TLC positive
   runs + `_Buggy` mutation kills + raw or structured counterexample traces, plus
   modeling `assumptions`, `action_anchors`, and `reachability_witnesses`). Use
   `scripts/run_tlc.py` (native Java + `tla2tools.jar` or `tlc` in `PATH`, with parallel
   `_Buggy` mutation checking) or `scripts/collect_tlc_results.py` (for existing logs) to
   populate `tla_models[]` automatically instead of transcribing state counts and traces
   by hand.
2. Render the single-file interactive HTML report (zero external dependencies) with
   source-anchor drift verification and local-path sanitization enabled:
   ```bash
   python "<skill_dir>/scripts/render_audit_report.py" \
     --input "<path>/audit-bundle.json" \
     --output "<path>/audit-report.html" \
     --repo-root "<repo_root>" \
     --reject-abs-paths
   ```
   (Pass `--redact-prefix "<local_root>"` if stripping local prefixes from raw logs before
   validation.)
3. The script always writes the HTML report and returns exit code `0` on `Gate=PASSED`
   or exit code `2` on `Gate=ATTENTION` (pass `--allow-fail` only when rendering a
   known-failing preview without breaking a pipeline). Inspect its printed summary
   counts (violations, broken nodes, drift, unbacked assumptions, fidelity gaps,
   `AbsPathLeaks`). Supports TLC `Invariant`, `Temporal property` (with lasso loop), and
   `Deadlock` counterexamples.
4. The rendered report provides:
   - **Live Layered Architecture & Proof Coverage Map** (color-coded: Tri-Verified,
     Partial/Blind Spot, Drift Warning, Broken; click any node to inspect bound proofs
     and source anchors).
   - **Interactive Counterexample & Mutation Swimlane Stepper** (step frame-by-frame
     through parsed TLC traces with changed-variable Diff highlighting so reviewers
     instantly see why each concurrency defense exists).
   - **Anti-Vacuity & Mutation Kill Matrix** (Z3 SAT witnesses, TLC coverage/dead-action
     flags, and `_Buggy.cfg` expected-vs-actual invariant kills).
   - **Modeling Fidelity, Assumptions & Traceability Panel** (Assumption Ledger with
     evidence status, Action-to-Code mappings, reachability witnesses, and `_Buggy`
     plausibility verification).

---

## 6. Change Closure Discipline

Before claiming a cross-boundary refactor or audit is complete:

- **Blast-Radius & Post-Audit Drift Check**: Map every modified file/constant/state transition back to its owning layer, anchored SMT theorems, covering TLA+ specs, and Action-to-Code anchors. Whenever a follow-up hot-fix edits control thresholds, timers, or feedback guards, re-verify the anchored rate-capacity/progress theorems and paired closed-loop simulation before closing — never leave post-audit edits unverified.
- **No Silent Degradation**: Never weaken an invariant, widen a forbidden-edge
  allowlist, add an unbacked assumption/`SF`, or skip a failing `_Buggy.cfg` check
  without explicit user approval.
- **Plain Evidence Summary**: Report exact counts (`DAG violations`, `SMT proved /
  vacuity-checked`, `TLC positive PASS + _Buggy kills + dead actions`, `Unbacked
  assumptions`, `Drift items`, and residual unmodeled gaps) with clickable links to the
  HTML report and source lines.
