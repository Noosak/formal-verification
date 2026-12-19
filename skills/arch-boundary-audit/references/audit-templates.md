# Tri-Pillar Audit Reference Templates

Domain-agnostic templates for the `arch-boundary-audit` skill. Adapt names and tiers
to the target project's real modules.

---

## 1. Pillar 1 — Declarative Structural DAG Checklist

Define and enforce these six rule groups in the repository's language-appropriate
checker (AST/import scanner, build-graph validator, or CI script):

1. **Layer Ordering**: Assign each module/package an integer rank (`L0` leaf → `LN`
   top). Reject any production import `src -> dst` where `rank(src) < rank(dst)` across
   the transitive public-interface closure.
2. **Intra-Layer Sub-Tiers**: Within a large layer, enforce strict intra-layer sub-tiers
   (e.g., orchestration -> primitive) so internal orchestration never forms cycles with
   internal primitives.
3. **Sibling Family Disjointness (`A ⊥ B`)**: List mutually independent peer families
   (e.g., `adapter_a`, `adapter_b`, `frontend_x`, `frontend_y`) and reject any direct or
   transitive import between distinct families.
4. **Private / Forbidden Symbol & Artifact Hygiene**:
   - Ban internal headers/modules from being imported outside their owning package.
   - Ban upper-layer role/presentation names inside lower core/resource layers.
   - When distinct build profiles exist (e.g., stripped or minimal builds), verify
     excluded modules/symbols are absent from the final binary/package.
5. **Intra-Node Cohesion, Anti-Umbrella & Anti-Laundering**:
   - Forbid catch-all umbrella interfaces/files aggregating unrelated domains,
     multi-contract implementation monoliths (`1 capability contract ↔ 1 cohesive unit`),
     and horizontal multi-backend conditional-compilation monoliths (`1 backend ↔ 1
     dedicated implementation unit` behind a thin facade).
   - Pair anti-monolith (`prod <= 800L`) with **anti-shallow-fragmentation**: move
     large inline test suites out first instead of slicing one cohesive state machine
     into `<50L` micro-files, `pub(super)` field bags, or `>=8`-parameter helpers.
   - Keep declarative composition roots free of domain protocol/payload parsers or
     data-plane engines.
   - Forbid intermediate pass-through re-exports laundering skip-layer calls,
     process-global mutable callback hooks, and duplicate wrappers or bound formulas over
     the same capability.
6. **Transitive Closure, Config/ABI Hygiene & Scanner Soundness**:
   - Check transitive header/export closure rather than 1-hop imports alone; isolate raw
     global build-configuration headers and forbid unguarded conditional layout/alignment
     fields that vary across translation units.
   - Treat disjunctive conditional-compilation guards mixing test and production flags as
     production code, tokenize string/comment literals so braces inside literals cannot
     desynchronize block tracking, verify non-default feature matrices and cross-target
     conditional branches, and scan root manifests plus in-tree/vendored sub-packages
     without permanent file exemptions.

---

## 2. Pillar 1/2 — Z3 Global Topological Acyclicity Template (`SMT-LIB2`)

Prove that a multi-module or multi-repository dependency graph has a strict
topological ordering (zero directed cycles):

```smt2
(set-logic QF_LIA)

; Assign an integer topological rank to every component C_0 .. C_k
(declare-const rank_presentation Int)
(declare-const rank_domain Int)
(declare-const rank_core Int)
(declare-const rank_storage Int)

; For every directed dependency edge u -> v, assert rank(u) > rank(v)
(assert (> rank_presentation rank_domain))
(assert (> rank_domain rank_core))
(assert (> rank_core rank_storage))

; SAT proves a valid strict acyclic topological order exists;
; UNSAT reveals a dependency cycle.
(check-sat)
(get-model)
```

---

## 3. Pillar 3 — TLA+ Paired Positive + `_Buggy` Mutation Template

Always gate each critical defense mechanism with a boolean constant (`Enable*` / `Fix*`)
so the exact same spec proves both safety (`TRUE`) and non-vacuity (`FALSE` catches the
target bug):

- **`1:1` Toggle Coverage**: Every `Enable*` / `Fix*` toggle in a spec MUST have a
  dedicated `*_Buggy*.cfg` mutation.
- **Anti-Flag-Echo Rule**: Never write mutations as `IF guard THEN safe ELSE bad' = TRUE`;
  a mutation must only disable the real guard and fail via natural state-space execution.
- **Static Unreferenced-Action & Caller Gate**: `run_tlc.py` fails unless every action
  operator in `.tla` is reachable from `Spec`/`Next`, and code audits must confirm `>= 1`
  real non-test production caller for every defended hook (with no pre-use self-clobbering
  flag overwrite).

```tla
CONSTANTS MaxItems, EnableGuard

\* Inside the critical transition:
ReleaseItem(actor, id, gen) ==
    /\ IF EnableGuard
       THEN itemGen[id] = gen        \* Real defense under test
       ELSE TRUE                     \* Buggy mutation: omits generation check
    /\ itemOwner' = [itemOwner EXCEPT ![id] = "FREE"]
    /\ UNCHANGED <<itemGen>>
```

**Positive Config (`ResourceLifecycle.cfg` — MUST PASS):**
```tla
SPECIFICATION Spec
CONSTANTS
    MaxItems = 2
    EnableGuard = TRUE
INVARIANTS
    TypeOK
    NoStaleRelease
PROPERTIES
    AllItemsEventuallyFree
```

**Adversarial Mutation Config (`ResourceLifecycle_Buggy.cfg` — MUST FAIL on `NoStaleRelease`):**
```tla
SPECIFICATION Spec
CONSTANTS
    MaxItems = 2
    EnableGuard = FALSE
INVARIANTS
    TypeOK
    NoStaleRelease
```

**Recommended TLC Invocations (CLI):**
```bash
# 1. Syntax check
sany ResourceLifecycle.tla

# 2. Exhaustive positive run with coverage report (check for 0-hit dead actions)
tlc -cleanup -workers auto -coverage 1 -config ResourceLifecycle.cfg ResourceLifecycle.tla

# 3. Adversarial mutation check (expect non-zero exit + exact invariant violation)
tlc -cleanup -workers 1 -config ResourceLifecycle_Buggy.cfg ResourceLifecycle.tla
```

---

## 4. Modeling Fidelity Templates & Checklists

Use these checklists while writing and reviewing SMT/TLA+ models to prevent both
**over-constrained false safety** and **under-constrained fake counterexamples**.

### 4.1 Atomicity Split Discipline

| Boundary in Real Code | Modeling Rule |
| :--- | :--- |
| Lock release / re-acquire, or non-CAS `read -> check -> write` | **MUST split** into separate TLA+ actions exposing intermediate state (catches TOCTOU). |
| Concurrent multi-variable publication (non-atomic multi-variable state publication and visibility reordering across concurrent actors) | **MUST split** across local writes vs. shared publication, or explicitly hand off to a memory-ordering / concurrency verifier (`loom`/CBMC). |
| Shared serial executor, single-thread event loop, or held lock | **MUST serialize** co-hosted actors in one execution domain; blocking inside it stalls sibling progress in the model. |
| Buffered / batched user-space write queue vs. transport flush | **MUST split** `EnqueueWriteBuffer` and `FlushToTransport` before `WaitNextEvent` so TLA+ exposes stranded-buffer deadlocks when `flush-before-idle` is omitted. |
| `1-to-N` entity multiplexing over bounded `M`-worker blocking pool | **MUST model** `M < N` worker permits explicitly so pool saturation, cancellation, and sibling head-of-line blocking are exercised. |
| Outermost entry/wrapper/decorator vs. internal helper | **MUST route** modeled calls through the outermost entry/wrapper so wrapper drops or pre-checks are never bypassed. |
| Completion-dependent state resets, async `await`, queue push/pop, RPC/packet send/receive, callback registration vs. firing | **MUST split** submit and completion into distinct actions and model message loss/reordering/partial failure. |
| State persistence vs. external notification / reply | **MUST split** so crash/restart can occur in between. |
| Teardown, detach, or resource deallocation (`Drain-Before-Free`) | **MUST split** `StopAdmission / SignalCancel`, `InFlightCallbackOrWorker`, `DrainJoin`, and `FreeUnderlyingPool` into distinct actions so premature free/use-after-free is exposed. |
| Local timeouts vs. wall-clock / remote timestamps | **MUST model** wall-clock jumps and remote clock domains independently; timeouts/leases depend strictly on monotonic local ticks. |
| Queue/ring backpressure & lossy streams | **MUST forbid** silent drops on discrete control queues; model lossy overwrite with explicit drop-counter increments. |
| Multi-step `k/N` initialization vs. partial-init failure | **MUST model** mid-init failure/cancellation unwinding steps `1..k-1` in reverse without clobbering active sibling instances. |
| Decoupled IPC / device-host version or capability negotiation | **MUST model** version/capability mismatch and unknown-field/TLV ingress with fail-closed rejection (never silent misinterpretation). |
| Timeout, cancellation, error return, reset/reconfig | **MUST model** on equal footing with the happy path. |
| Payload bytes, logging/metrics, unrelated pure helpers | **Abstract away** (or group via `SYMMETRY`) to prevent state explosion without shrinking concurrency. |

### 4.2 Small-Scope Minimum Bounds

| Bug Class Under Audit | Minimum Non-Trivial Bound | Rationale |
| :--- | :--- | :--- |
| Concurrency race / mutual exclusion / lock ordering | `>= 2` concurrent actors/requesters | `1` actor cannot exhibit a race. |
| ABA / stale token / delayed callback re-entry | `>= 3` epochs/generations (or full `A -> B -> A` cycle) | `2` states often cannot separate fresh vs. recycled tokens. |
| Capacity / queue / sliding window / eviction | Capacity `C >= 2` and total requests `>= C + 1` | Forces saturation, backpressure, wrap, or eviction paths. |
| Dynamic lifecycle topology (participants / sessions / resources) | `Create/Open`, `Destroy/Close`, `Reconfigure` interleaved with active/constrained states | Freezing dynamic topology into static `Init` hides entry/exit races and bypass paths. |
| Drain-Before-Free teardown / async cancellation | `>= 1` active callback/worker in flight concurrent with shutdown | Reveals premature resource free before in-flight work drains. |
| `1-to-N` multiplexed pool / reactor fan-out | Entities `N >= M + 1` over Pool Workers `M >= 2` | Exposes worker-pool queueing, cross-entity starvation, and cancellation while queued. |
| Fixed-width arithmetic / wrap / overflow (Z3) | Exact `QF_BV` bit-width & signedness | Never substitute unbounded `Int` for machine integers. |
| Multi-regime runtime capability / alignment parameters | Parameterize across all valid/negotiated granularities (e.g., block, packet, page, or word sizes) | Proving only one default granularity hides truncation, rounding, or alignment bugs on other runtime modes. |

### 4.3 Assumption Ledger & Lower-Level Handoff Template

Every excluded external fault, atomicity claim, fairness premise (`WF`/`SF`), external
environment axiom, or folded-out sub-state detail must be explicitly logged, backed by
code or a runtime/hardware contract, and assigned a concrete lower-level verifier handoff
whenever the coarse model abstracts away implementation mechanics:

| ID | Model | Category | Assumption / Folded-Out Detail | Code / Contract Evidence | Lower-Level Handoff | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `A1` | `SessionLifecycle` | `environment` | Single-writer loop preserves FIFO enqueue order. | `src/core/loop.rs:88..112` | `N/A` (single-threaded contract) | `backed` |
| `A2` | `SessionLifecycle` | `atomicity` | Claim + generation bump publish under one mutex (intra-object offsets & memory ordering folded out). | `src/core/slot.rs:40..62` | `Acquire/Release audit` + `loom` test | `backed` |
| `A3` | `SessionLifecycle` | `fairness` | Ready worker tasks eventually receive CPU time (`WF`). | Runtime scheduler contract | `N/A` (runtime contract) | `contract` |
| `A4` | `SessionLifecycle` | `abstraction` | Internal validation branches folded into coarse `Reject` step. | `src/gateway/validate.rs:14..48` | Targeted boundary `unit test` | `backed` |
| `A5` | `SessionLifecycle` | `environment` | Peer never sends duplicate completion notices. | *(missing)* | *(missing)* | `unbacked` |

Status values:
- `backed`: Verified directly by a `file:line` mechanism in the audited codebase.
- `contract`: Guaranteed by an explicit external/hardware/OS/runtime specification.
- `unbacked`: No verified mechanism yet (treated as a reviewable blind spot).
- `drift`: Referenced code changed and the assumption must be re-audited.

### 4.4 Bidirectional Traceability Mapping Template (`model ↔ code`)

Verify traceability in **both directions**:
- **Forward (`model -> code`)**: Bind every TLA+ action (and key state variable) to its
  implementing code span so refactors altering locking or async boundaries immediately
  surface as `drift`. Run `run_tlc.py` to enforce zero unreferenced `.tla` action operators.
- **Reverse (`code -> model`)**: Enumerate *all* production call sites touching a protected
  state (creating, mutating, enforcing, or unblocking it — including dynamic lifecycle
  admission, recovery, teardown, and reconfiguration paths), confirm none bypass the model,
  and verify `>= 1` real non-test production caller for every defended hook with no pre-use
  self-clobbering flag overwrite.

| Model | TLA+ Action | Source Span | Atomicity / Split Note | Reverse Entry Audit | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SessionLifecycle` | `Acquire` | `src/core/slot.rs:40..62` | Single mutex critical section; split before async send. | Sole claim site checked via symbol refs | `ok` |
| `SessionLifecycle` | `CompleteCallback` | `src/gateway/cb.rs:19..54` | Async callback arrives without holding acquire lock. | All completion & timeout unblock sites mapped | `ok` |

### 4.5 Five-Way Fidelity Calibration & Red-Flag Veto Checklist

Before accepting a green proof:
1. **Reachability, Unreferenced-Action & Caller Gate**: Run `run_tlc.py` (enforces static
   unreferenced-action check across `.tla` operators and `-coverage 1` with zero 0-hit
   actions), verify core positive/recovery milestones are reachable (e.g., temporary negated
   invariant `~CompletedRecovery` produces a valid witness trace), and verify `>= 1` real
   non-test production caller per defended hook with no pre-use self-clobbering flag overwrite.
2. **Counterexample Plausibility & `1:1` Anti-Flag-Echo Mutation Audit**: Confirm every
   `Enable*`/`Fix*` toggle has a dedicated `*_Buggy*.cfg` mutation with zero Flag-Echo
   mutations (`IF guard THEN safe ELSE bad' = TRUE`), and walk every step of each
   `*_Buggy*.cfg` counterexample against real source code:
   - Impossible step in real code → model is **under-constrained** (tighten with real mechanism).
   - Known real bug class not reproduced when its guard is disabled → model is
     **over-constrained** (split actions or make environment more hostile).
3. **Bidirectional Exhaustiveness & Executable Drift Check (`model ↔ code`)**: Confirm
   verification scripts parse constants, bit-widths, and guards directly from real source
   (`DRIFT` check rather than hand-copied literals), Assumption Ledger evidence pointers
   (plus lower-level handoffs) and TLA+ Action-to-Code spans match the current tree, and
   all production paths touching a protected state are reverse-enumerated against the model.
4. **Necessary-and-Sufficient Guard Exactness & Non-Tautology**: Confirm modeled guards
   match exact implementation boolean predicates; audit implication polarity and non-tautology
   (`A => B` vs `B => A`); prove both post-action invariant safety AND that the exact code
   guard triggers only when its required triggering condition holds, never prematurely or
   unconditionally (paired with a `_Buggy` mutation); and verify `Advertised(s) => Admissible(s)`
   via shared cross-boundary artifacts/fixtures rather than symmetric mocks.
5. **Trace Conformance (Optional for Critical State Machines)**: Replay key TLC traces
   as deterministic unit tests against the real implementation.

**Immediate Veto Red Flags (Reject & Remodel):**
- Model was written around the bugfix rather than the original concurrent interaction.
- One atomic action spans a lock release, non-atomic multi-variable state publication and visibility reordering across concurrent actors, I/O hop, or async boundary.
- Co-serialized actors sharing an executor/thread/lock are modeled as independent parallel actors, or modeled paths bypass outermost wrappers/decorators or omit loss/reordering on completion-dependent resets.
- Only `TypeOK`, tautological invariants, or wrong-polarity implications (`B => A` for `A => B`) are checked.
- Flag-Echo mutations (`IF guard THEN safe ELSE bad' = TRUE`), missing `1:1` `_Buggy` mutations for `Enable*`/`Fix*` toggles, or unreferenced `.tla` action operators omitted from `Spec`/`Next`.
- `SF` or ad-hoc guards were added solely to silence a counterexample without code/contract backing.
- Toy bounds (`Actors = 1`, `Capacity = 1`, or unbounded `Int` for machine bit-vectors).
- Dynamic participants or resources are frozen into static `Init` instead of modeling interleaved lifecycle transitions (`Create/Open`, `Destroy/Close`, `Reconfigure`).
- Reverse code paths touching a protected state were not enumerated, a defended hook has `0` non-test production callers, or a flag is self-clobbered before use.
- Critical transition guards only prove post-action safety without necessary-and-sufficient guard exactness.
- Constants/widths are hand-copied instead of parsed from source, cross-boundary contracts are tested only via symmetric mocks, or folded-out sub-state details lack a lower-level verifier handoff.
- Claiming `1-to-N` concurrency scalability from memory-bound arithmetic alone while production code spawns unbounded `Theta(N)` OS threads/handles, runs `Theta(N)` Hz timeout-polling loops at idle, or omits `flush-before-idle` on buffered writers.

---

## 5. `audit-bundle.json` Schema (Input to `scripts/render_audit_report.py`)

```json
{
  "project": "Example Distributed System",
  "generated_at": "2026-01-01T00:00:00Z",
  "git_ref": "main@abc1234",
  "summary_notes": "Optional short audit scope note and residual unmodeled boundaries.",
  "layers": [
    { "id": "L3", "name": "L3 Presentation & Orchestration", "order": 3 },
    { "id": "L2", "name": "L2 Domain Logic", "order": 2 },
    { "id": "L1", "name": "L1 Core Protocol & State", "order": 1 },
    { "id": "L0", "name": "L0 Infrastructure & Leaf Utils", "order": 0 }
  ],
  "nodes": [
    {
      "id": "api_gateway",
      "label": "API Gateway",
      "layer": "L3",
      "sublayer": "orchestration",
      "repo": "service-a",
      "status": "partial",
      "paths": ["src/gateway/"],
      "dag_rules": ["L3 may call L2/L1; forbidden to touch L0 directly"],
      "smt_ids": [],
      "tla_ids": ["SessionLifecycle"],
      "anchors": [
        { "symbol": "MAX_INFLIGHT", "file": "src/gateway/mod.rs:14", "value": "16", "status": "ok" }
      ]
    },
    {
      "id": "state_core",
      "label": "Core State Engine",
      "layer": "L1",
      "sublayer": "primitive",
      "repo": "service-a",
      "status": "verified",
      "paths": ["src/core/"],
      "dag_rules": ["Zero imports from L2/L3", "Zero concrete adapter names"],
      "smt_ids": ["Z1"],
      "tla_ids": ["SessionLifecycle"],
      "anchors": [
        { "symbol": "WINDOW_SIZE", "file": "src/core/window.rs:22", "value": "16", "status": "ok" }
      ]
    }
  ],
  "edges": [
    { "from": "api_gateway", "to": "state_core", "kind": "allowed", "evidence": "src/gateway/mod.rs:4" }
  ],
  "dag_violations": [
    { "rule": "NO_SKIP_LAYER", "from": "api_gateway", "to": "raw_storage", "file": "src/gateway/bad.rs:99", "detail": "Forbidden direct import" }
  ],
  "assumptions": [
    {
      "id": "A1",
      "model_id": "SessionLifecycle",
      "category": "environment",
      "statement": "Single-writer event loop preserves FIFO enqueue ordering.",
      "evidence": "src/core/loop.rs:88..112",
      "handoff": "N/A (single-threaded contract)",
      "status": "backed"
    },
    {
      "id": "A2",
      "model_id": "SessionLifecycle",
      "category": "fairness",
      "statement": "Ready worker tasks eventually execute (WF).",
      "evidence": "Runtime scheduler contract",
      "handoff": "N/A (runtime contract)",
      "status": "contract"
    }
  ],
  "smt_proofs": [
    {
      "id": "Z1",
      "name": "Sequence Wrap-Around Bounds",
      "logic": "QF_BV",
      "status": "PROVED",
      "vacuity_checked": true,
      "sat_witness": "base=0xFFFFFFF8, win=16, seq=0x00000002",
      "nodes": ["state_core"],
      "anchors": ["src/core/window.rs:22..45"],
      "summary": "Unsigned modular distance strictly separates in-window and retired IDs across 2^32 wrap."
    }
  ],
  "tla_models": [
    {
      "id": "SessionLifecycle",
      "spec": "formal/SessionLifecycle.tla",
      "status": "PASS",
      "generated_states": 42180,
      "distinct_states": 6120,
      "diameter": 14,
      "coverage_checked": true,
      "dead_actions": [],
      "invariants": ["TypeOK", "OwnershipDisjoint", "NoStaleRelease"],
      "liveness": ["AllSlotsEventuallyFree"],
      "nodes": ["api_gateway", "state_core"],
      "action_anchors": [
        {
          "action": "Acquire",
          "file": "src/core/slot.rs:40..62",
          "atomicity_note": "Held under mutex; split before async dispatch.",
          "status": "ok"
        }
      ],
      "reachability_witnesses": [
        { "milestone": "FullRecoveryCycle", "reachable": true, "steps": 6 }
      ],
      "mutations": [
        {
          "config": "SessionLifecycle_Buggy.cfg",
          "toggle": "EnableGuard = FALSE",
          "expected_invariant": "NoStaleRelease",
          "actual_invariant": "NoStaleRelease",
          "killed": true,
          "plausibility_checked": true,
          "trace_steps": [
            {
              "step": 1,
              "action": "Initial predicate",
              "actor": "System",
              "state": { "owner": "FREE", "gen": "0", "inFlight": "FALSE" }
            },
            {
              "step": 2,
              "action": "Acquire",
              "actor": "WorkerA",
              "state": { "owner": "WorkerA", "gen": "1", "inFlight": "TRUE" }
            }
          ],
          "raw_tlc_output": ""
        }
      ]
    }
  ]
}
```

### Node `status` Values
- `verified`: DAG clean + covering SMT and/or TLA+ (with non-vacuity checks) all pass.
- `partial`: DAG clean, but missing SMT or TLA+ proof coverage (blind spot).
- `drift`: Source anchor changed or unverified against bound proof/spec.
- `broken`: Active DAG violation, SMT counterexample, TLC failure, or unkilled `_Buggy` mutation.
- `exempt`: Pure leaf/tooling module intentionally outside formal proof scope.

### Strict Gate Requirements (No Legacy Optionality & Fail-Closed Runners)
Automated formal gate runners must require all configured proof engines (`SMT`,
model checker, source-anchor check) by default, fail non-zero if a solver or binding is
missing, and never emit `PASSED` when any check was skipped under an explicit opt-out.
`render_audit_report.py` enforces strict gate soundness before returning `Gate=PASSED`
(exit code `0`; returns exit code `2` on `Gate=ATTENTION` unless `--allow-fail` is set):
- **Non-Empty & Referentially Clean**: At least one SMT proof or TLA+ model must exist;
  zero `dag_violations`, zero `forbidden` edges, zero `broken` nodes, zero dangling
  layer/node/model/SMT references, and no node marked `verified` without bound proofs.
- **SMT Soundness**: Every SMT proof requires `status: "PROVED"`, `vacuity_checked: true`,
  a non-empty `sat_witness`, and at least one non-empty `file:line` anchor.
- **TLA+ Fidelity**: Every TLA+ model requires `status: "PASS"`, `distinct_states > 1`,
  `coverage_checked: true` with zero `dead_actions`, at least one non-`TypeOK` safety
  invariant, backed/contract `assumptions` (zero `unbacked`/`drift`; entries with
  `category` in `atomicity`/`abstraction` MUST provide a non-empty `handoff` for the
  lower-level verifier), complete `action_anchors` (`path:line` + `atomicity_note`, zero
  `drift`), reachable `reachability_witnesses`, and paired `_Buggy` mutation(s) where
  `actual_invariant == expected_invariant`, a counterexample trace is attached, and
  `plausibility_checked: true`.

### TLC Raw Trace Parsing
In `mutations[].raw_tlc_output` (or `tla_models[].raw_tlc_output`), you may paste raw
TLC counterexample stdout instead of hand-writing `trace_steps`; `render_audit_report.py`
automatically parses standard `State N: <Action ...>` blocks into step-by-step state
diffs.
