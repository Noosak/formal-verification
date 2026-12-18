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

- **Mode A — Pre-Code Design Boundary Gate (Before Implementation)**: Run when abstracting a new subsystem, evolving a cross-boundary contract, or planning a cross-layer refactor. Verify proposed layer topology, boundary/admission invariants (Z3), and abstract concurrency/lifecycle models (TLA+ with `_Buggy.cfg`) against the design spec / ADR *before* writing code, paired with minimal empirical checks for any quantitative assumptions.
- **Mode B — Post-Implementation Audit Gate**: Run when the user explicitly requests an architecture/boundary audit or visual verification report, after major cross-layer refactors, or when establishing/updating formal boundary gates anchored to exact `file:line` spans.
- **Skip** for routine single-file edits, trivial bug fixes, documentation tweaks, local changes that do not cross module/layer boundaries or alter verified invariants, and isolated research spikes / sandbox prototypes (which only require lightweight anti-self-deception parity and train/eval isolation checks until promoted to committed modules).

---

## 1. Pillar 1 — Structural Topology & Boundary Gate (DAG)

Turn architectural boundaries into executable, zero-violation checks rather than informal conventions (applying equally to atomic functional modules and composite architectural layers):

1. **Strict One-Way Layering & Transitive Closure**: Define ordered tiers (`Upper → Lower`, plus optional intra-layer sub-tiers such as orchestration → primitive). Reject every upward or skip-layer edge across the **transitive closure** of public interfaces and re-exports, not only 1-hop direct imports.
2. **Sibling Mutual Exclusion (`A ⊥ B`)**: Independent peer families (e.g., pluggable adapters, domain modules, or protocol frontends) must have zero direct or transitive cross-family imports.
3. **Core Purity, Transitive Config/ABI Hygiene & Zero-Leakage Contracts**: Lower and core layers must never import upper-layer presentation semantics, concrete external adapters, or deployment-specific glue; conversely, upper/protocol layers must never absorb internal resource-partitioning details, runtime dialect assumptions, or concrete dependency state machines. Public interfaces must not transitively pull raw global build-configuration headers or unguarded conditional struct/alignment fields that cause cross-translation-unit layout drift. Shared arbitration/coordination layers operate on opaque tokens rather than naming concrete upper-layer roles.
4. **Intra-Node Cohesion, Anti-Umbrella & Anti-Laundering**: Reject vertex-collapsing workarounds that pass edge-only DAG checks without real decoupling: catch-all umbrella interfaces/files (`*common*`, `*misc*`, omnibus platform headers) bundling unrelated domains, multi-contract implementation monoliths (`1 capability contract ↔ 1 cohesive unit`), horizontal multi-backend conditional-compilation monoliths (`1 backend ↔ 1 dedicated unit` behind a thin platform facade), domain payload/protocol/data-plane logic pushed upward into declarative composition roots, intermediate-layer pass-through re-exports laundering skip-layer dependencies, process-global mutable callback backdoors, and `1:N` duplicate wrappers, formulas, codecs, or constants left behind by either parallel workstreams or single-track layer extractions (retire old copies or lock unavoidable cross-layer mirrors with compile-time equality assertions at the bridging layer).
5. **Workload, Ownership & Execution-Plane Orthogonality**: Separate workloads with incompatible access or ordering semantics; ensure multiple policies or state machines reacting to shared state have non-conflicting ownership; keep latency-critical execution paths free of blocking I/O or synchronous external RPCs; and never deform an adjacent layer to mask a limiter owned by another layer.
6. **Execution-Context Compatibility**: Calls crossing concurrency, interrupt, blocking, or thread-affinity boundaries must respect callee context constraints (never invoke blocking, lock-acquiring, or non-reentrant callees from incompatible contexts).
7. **Wrapper & Variant Exhaustiveness**: Delegation wrappers/adapters cannot silently drop defaulted methods or invariants; capability/variant switches must cover all variants exhaustively without silent bypasses.
8. **Artifact, Conditional-Profile, Diff-to-Gate & Scanner Soundness (When Applicable)**: If the project defines distinct build profiles, feature gates, or split deliverables: (a) enforce conditional/optional-dependency profile gates by distinguishing unconditional edges from opt-in feature-gated edges and asserting both manifest optionality and that the resolved minimal-profile dependency graph excludes forbidden heavy/lower packages (compilation alone does not prove exclusion); (b) assert **negative separation invariants** alongside positive checks on split deliverables so separated binaries/artifacts are genuinely distinct rather than aliased/linked copies; (c) verify non-default feature combinations across all targets (including **diff-to-gate coverage** that executes modified conditionally-guarded targets and build/packaging/audit scripts rather than relying on default runs or syntax parsing alone) and type-check inactive target conditional branches via cross-target checks (or record uncompiled branches explicitly as audit blind spots). Keep boundary scanners themselves sound: treat disjunctive compile-time guards combining test and production predicates as **production code**, tokenize string/comment delimiters safely so braces inside literals never desynchronize block filtering, ensure prose/comments match actual checked regex/symbol lists, and scan root package manifests plus in-tree or vendored sub-packages without permanent ad-hoc file exemptions.
9. **Global Acyclicity Proof**: For complex multi-module or multi-repo graphs, verify global topological acyclicity via a deterministic DAG script and/or Z3 ordering proof (`order(u) > order(v)` for every directed dependency `u → v`).

---

## 2. Pillar 2 — Invariant, Bounds & Contract Gate (Z3 SMT)

For arithmetic, layout, encoding, and contract invariants that span architectural boundaries — bounds/wrap-around, contract-vs-enforcement coherence (`Advertised(s) => Admissible(s)`), multi-regime capability and alignment coherence (quantifying over all valid/negotiated runtime granularities rather than hardcoding one default), necessary-and-sufficient guard exactness (post-action invariant safety AND triggering only when required, never prematurely or unconditionally), hysteresis separation (`enter` vs. `exit` disjoint across jitter) and cascading retry-budget amplification bounds for layered feedback/retry contracts, idempotent trigger consumption, mutual exclusion/conflict matrices, single-source formula consolidation, and codec/refactor equivalence:

1. **Exact Machine & Multi-Regime Semantics**: Encode fixed-width bit-vectors (`QF_BV`) matching the implementation's actual integer widths and signedness, and parameterize proofs across the full valid range of negotiated runtime granularities (block, packet, page, or word sizes) rather than verifying a single compile-time default. Hand off floating-point (`IEEE-754`), quantized, SIMD, and accelerator kernel semantics outside `QF_BV` integer coverage to deterministic cross-backend reference parity and `NaN`/`Inf`/subnormal poison tests.
2. **Mandatory Non-Vacuity & Polarity Audit**: Always run with `check_vacuity=True` (verify assumptions are `SAT` with a concrete `vacuity_witness` before proving `(not property)` is `UNSAT`), and explicitly audit implication polarity and non-tautology (`A => B` vs `B => A`). Use `prove_batch` when verifying multiple independent boundary lemmas in one round-trip.
3. **Executable Source-Constant Extraction & Anti-Drift Anchoring**: In **Mode A (Pre-Code)**, anchor every constant, bound, and boundary contract to its design spec / ADR section; in **Mode B (Post-Implementation)**, verification scripts MUST parse constants, bit-widths, enum bounds, and guard thresholds directly from real source code (failing on `DRIFT`) rather than duplicating hand-copied literals, cite exact `file:line` spans, and verify cross-boundary contracts via shared artifacts/fixtures rather than symmetric mocks.

---

## 3. Pillar 3 — Concurrent State-Machine & Mutation Gate (TLA+ / TLC)

For stateful lifecycles crossing concurrency, async, actor, or repository boundaries
(ownership conservation, generation/epoch invalidation, fail-closed policy transitions,
reconfiguration/teardown liveness):

1. **Exhaustive Safety + Liveness**: Check crisp safety invariants (`TypeOK`, disjoint
   ownership, conservation, no stale-generation corruption) and fairness-guarded
   liveness (`<>` convergence / no permanent starvation or deadlock).
2. **Mandatory 1:1 Paired Mutation Falsification (`*_Buggy.cfg`) & Anti-Flag-Echo**:
   - Every critical TLA+ spec MUST include boolean defense switches (`Enable*` / `Fix*`),
     and **every** defensive switch MUST have a dedicated `*_Buggy*.cfg` mutation
     (`1:1` toggle coverage):
     - `Spec.cfg` (`Enable* = TRUE`) → **MUST PASS** exhaustively.
     - `Spec_Buggy*.cfg` (`Enable* = FALSE`) → **MUST FAIL** on the exact target invariant.
   - **Ban Flag-Echo Mutations**: Never write mutations as `IF guard THEN safe ELSE bad' = TRUE`;
     a mutation must only disable the real guard and fail via natural state-space execution.
   - A positive `PASS` without verified `1:1` `_Buggy*.cfg` kills is incomplete against vacuity.
3. **Unreferenced-Action, Coverage & Caller Audit**: Run `run_tlc.py` (enforces the static
   unreferenced-action check: every action operator defined in `.tla` must be reachable from
   `Spec`/`Next`) and TLC `-coverage 1` (zero `0`-hit actions). In code, verify `>= 1` real
   non-test production caller for every defended hook and confirm no pre-use self-clobbering
   flag overwrite.

---

## 4. Modeling Fidelity Gate (Preventing Unfaithful Models)

A green solver run proves nothing if the model is over-constrained (hiding real bugs)
or under-constrained (emitting impossible counterexamples). Apply these five rules
while constructing and reviewing any SMT or TLA+ model:

1. **Atomicity, Concurrency Topology & Outer-Entry Fidelity**: Never merge multi-step code
   into one atomic TLA+ action across a real preemption or observation boundary. Always split
   across lock releases, non-atomic read-check-write sequences, non-atomic multi-variable
   state publication and visibility reordering across concurrent actors, async/IO/message
   hops, state-update vs. external-notification boundaries, and timeout/cancel/error paths.
   Match concurrency boundaries strictly to actual serialization domains (never model
   co-serialized work on one executor/thread/lock as independent parallel actors; blocking
   inside a shared executor must stall sibling progress in the model), route modeled paths
   through actual outermost wrappers/decorators rather than inner shortcuts, and model message
   loss/reordering/partial failure wherever state reset depends on completion. Prune
   irrelevant payload bytes or apply `SYMMETRY` to control state explosion—never collapse
   concurrency boundaries.
2. **Hostile Environment, Recurrent Faults & Assumption Ledger with Lower-Level Handoff**:
   Outside the verified module, default to adversarial and recurrent external faults
   (reordering, duplication, loss, stale delivery/ABA, re-entry, cancellation,
   crash/restart, and recurring faults so liveness is not vacuous under "faults stop
   forever"). Log every excluded fault, atomicity claim, fairness premise (`WF`/`SF`),
   external environment axiom, and **folded-out sub-state detail** in an explicit
   **Assumption Ledger** anchored to `file:line` or an external contract, and require an
   explicit **Lower-Level Verifier Handoff** (memory-ordering audit, `loom`/CBMC,
   sanitizer, cross-backend floating-point/quantized/accelerator kernel parity + poison tests,
   durable torn-write / atomic-commit crash-consistency verification, or targeted test) for every
   detail abstracted away by the coarse model (whenever numerical compute is modeled as exact
   or storage persistence as an atomic write).
   Never add `SF` to external or fallible actions just to make liveness pass; unbacked
   assumptions or unhanded-off abstraction seams count as reviewable blind spots.
3. **Small-Scope Minimums & Full Lifecycle**: Never use toy bounds that make the bug
   class mathematically unconstructible: use `>= 2` concurrent actors for races, `>= 3`
   epochs/states for ABA or stale-token re-entry, capacity `C >= 2` with `>= C + 1`
   requests for exhaustion/eviction/wrap, and exact `QF_BV` bit-widths (never unbounded
   `Int`) for fixed-width machine arithmetic in Z3. Whenever participants or resources can
   enter, exit, or reconfigure dynamically, model dynamic lifecycle transitions
   (`Create/Open`, `Destroy/Close`, `Reconfigure`) interleaved with active/constrained
   states—never freeze dynamic topology into static `Init`.
4. **Five-Way Fidelity Calibration**:
   - **Reachability, Unreferenced-Action & Caller Check**: Beyond 0 dead actions (`-coverage 1`)
     and `run_tlc.py`'s static unreferenced-action check (every `.tla` action operator reachable
     from `Spec`/`Next`), verify key positive and recovery milestones are actually reachable
     (e.g., temporary negated milestone check) and confirm `>= 1` non-test production caller
     for every defended hook (with no pre-use self-clobbering flag overwrite).
   - **Counterexample Plausibility & `1:1` Anti-Flag-Echo Audit**: Confirm `1:1` `_Buggy*.cfg`
     coverage for every `Enable*`/`Fix*` toggle with zero Flag-Echo mutations (`IF guard THEN
     safe ELSE bad' = TRUE`), and inspect every `_Buggy.cfg` trace step against real source
     code. An impossible step means the model is under-constrained; inability to reproduce a
     known real bug class means the model is over-constrained.
   - **Bidirectional Action-to-Code Exhaustiveness (`model ↔ code`)**: Map each TLA+
     `Action` and key state variable forward (`action -> file:line` plus lock/async
     boundary) AND perform **reverse entry exhaustiveness** (`code -> model`): enumerate
     *all* production call sites touching a protected state (creating, mutating, enforcing,
     or unblocking it) and confirm none bypass the model.
   - **Necessary-and-Sufficient Guard Exactness & Non-Tautology**: Encode exact implementation
     boolean predicates (not paraphrases); audit implication polarity and non-tautology (`A => B`
     vs `B => A`); prove both post-action invariant safety AND that the exact code guard
     triggers only when its required triggering condition holds, never prematurely or
     unconditionally (paired with a `_Buggy` mutation); and verify `Advertised(s) => Admissible(s)`
     via shared cross-boundary fixtures/artifacts rather than symmetric mocks.
   - **Trace Conformance (High-Risk Paths)**: Optionally replay representative TLC
     traces as deterministic unit tests against the real implementation.
5. **Red-Flag Veto**: Reject models built around a patch instead of the underlying
   interaction, super-atomic transitions, co-serialized actors modeled as independent parallel
   actors, inner shortcuts bypassing outermost wrappers, unmodeled completion-dependent loss,
   tautological invariants (`TypeOK`-only) or wrong implication polarity, Flag-Echo mutations,
   unreferenced `.tla` action operators, missing `1:1` toggle mutations, missing production
   callers or pre-use self-clobbering flag overwrites, unbacked guards/`SF`, `N=1` bounds,
   static-only `Init` hiding dynamic lifecycle bypasses, unexamined reverse code entries,
   one-sided safety proofs without necessary-and-sufficient guard exactness, hand-copied
   constants instead of executable source extraction, symmetric-mock contract tests, or
   unhanded-off abstraction seams. See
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

- **Blast-Radius & Post-Audit Drift Check**: Map every modified file/constant/state
  transition back to its owning layer, anchored SMT theorems, covering TLA+ specs, and
  Action-to-Code anchors. Whenever a follow-up edit modifies anchored bounds, predicates,
  or state-transition guards, re-verify the affected proofs and regression tests before
  closing — never leave post-audit edits unverified.
- **Stale-Proof Retirement**: Treat any proof, assertion, or model anchored to retired
  fields, removed paths, or superseded contracts as `DRIFT / OBSOLETE` and delete or
  rewrite it in the same wave rather than keeping dead green checks.
- **Empirical Boundary Reachability**: Disclose which boundary regimes real tests
  actually exercised (limits, rejections, fallbacks, recovery) and flag interior-only
  green runs explicitly.
- **Post-Merge Cohesion, Capability De-Duplication, Build-Matrix & Scanner Audit**: Before closing multi-module or parallel-worker changes, verify that shared contracts were reconciled to `1:1` capability uniqueness (zero overlapping resource wrappers, catch-all umbrella sinks, horizontal multi-backend monoliths, declarative-root domain bloat, or pass-through re-export bypasses), instance state resets cleanly, non-default feature matrices and cross-target conditional branches type-check cleanly, and static boundary scanners cover root manifests, in-tree/vendored sub-packages, and disjunctive test-or-production conditional blocks.
- **No Silent Degradation & Fail-Closed Runners**: Never weaken an invariant, widen a forbidden-edge
  allowlist, add an unbacked assumption/`SF`, or skip a failing `_Buggy.cfg` check
  without explicit user approval. Automated formal gate runners MUST execute every configured
  pillar (`SMT`, model checker, source-anchor & DAG checks) by default and exit non-zero
  when a required solver/dependency is missing; degraded runs MUST require an explicit
  opt-out flag and print `PARTIAL / UNVERIFIED`, never `PASSED`.
- **Plain Evidence Summary**: Report exact counts (`DAG violations`, `SMT proved /
  vacuity-checked`, `TLC positive PASS + _Buggy kills + dead actions`, `Unbacked
  assumptions`, `Drift items`, and residual unmodeled gaps / empirical boundary coverage)
  with clickable links to the HTML report and source lines.
