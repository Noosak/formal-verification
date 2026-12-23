# Tri-Pillar Audit Reference Templates

Domain-agnostic templates for `arch-boundary-audit` using native Z3, TLA+/TLC,
and the thin `scripts/run_tlc.py` runner (zero HTML/bundle scaffolding).

---

## 1. Pillar 1 — Declarative Structural DAG Checklist

1. **Layer Ordering**: Assign each module/package an integer rank (`L0` leaf -> `LN`
   top). Reject any production import `src -> dst` where `rank(src) < rank(dst)` across
   the transitive public-interface closure.
2. **Intra-Layer Sub-Tiers**: Enforce strict sub-tiers (e.g., orchestration -> primitive)
   inside large layers so internal orchestration never cycles with primitives.
3. **Sibling Family Disjointness (`A ⊥ B`)**: Reject direct or transitive imports
   between mutually independent peer families (adapters, backends, frontends).
4. **Private / Forbidden Symbol & Artifact Hygiene**: Ban internal header/module leaks,
   upper-layer role names in lower core layers, and excluded modules in minimal builds.
5. **Intra-Node Cohesion, Anti-Umbrella & Anti-Laundering**: Forbid `*common*`/`*misc*`
   umbrellas, multi-backend conditional monoliths, domain parsers in composition roots,
   pass-through re-export laundering, global mutable callbacks, and shallow `<50L`
   micro-splits (`pub(super)` field bags or `>=8`-param helpers).
6. **Transitive Closure, Config/ABI Hygiene & Scanner Soundness**: Check transitive
   export closure, isolate raw build-config headers, tokenize literals safely, scan
   root + sub-packages without permanent file exemptions, and fail closed on `0` edges.

---

## 2. Pillar 1/2 — Z3 Global Topological Acyclicity Template (`SMT-LIB2`)

```smt2
(set-logic QF_LIA)

(declare-const rank_presentation Int)
(declare-const rank_domain Int)
(declare-const rank_core Int)
(declare-const rank_storage Int)

; For every directed dependency edge u -> v, assert rank(u) > rank(v)
(assert (> rank_presentation rank_domain))
(assert (> rank_domain rank_core))
(assert (> rank_core rank_storage))

; SAT proves a strict acyclic topological order exists; UNSAT reveals a cycle.
(check-sat)
(get-model)
```

---

## 3. Pillar 3 — TLA+ Paired Positive + `_Buggy.cfg` Mutation Template

- **`1:1` Toggle Coverage**: Every `Enable*` / `Fix*` toggle MUST have a dedicated
  `*_Buggy*.cfg` mutation.
- **Anti-Flag-Echo Rule**: Never write `IF guard THEN safe ELSE bad' = TRUE`; only
  disable the real guard so failure emerges from natural state-space execution.

```tla
CONSTANTS MaxItems, EnableGuard

ReleaseItem(actor, id, gen) ==
    /\ IF EnableGuard
       THEN itemGen[id] = gen
       ELSE TRUE
    /\ itemOwner' = [itemOwner EXCEPT ![id] = "FREE"]
    /\ UNCHANGED <<itemGen>>
```

Positive (`ResourceLifecycle.cfg` — MUST PASS):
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

Adversarial (`ResourceLifecycle_Buggy.cfg` — MUST FAIL on `NoStaleRelease`):
```tla
SPECIFICATION Spec
CONSTANTS
    MaxItems = 2
    EnableGuard = FALSE
INVARIANTS
    TypeOK
    NoStaleRelease
```

Run via `scripts/run_tlc.py` or native TLC:
```bash
python3 skills/arch-boundary-audit/scripts/run_tlc.py \
  --spec ResourceLifecycle.tla --config ResourceLifecycle.cfg
# or native CLI:
sany ResourceLifecycle.tla
tlc -cleanup -workers auto -coverage 1 -config ResourceLifecycle.cfg ResourceLifecycle.tla
tlc -cleanup -workers 1 -config ResourceLifecycle_Buggy.cfg ResourceLifecycle.tla
```

---

## 4. Modeling Fidelity Templates & Checklists

### 4.1 Atomicity Split Discipline

| Boundary in Real Code | Modeling Rule |
| :--- | :--- |
| Lock release / re-acquire, or non-CAS `read -> check -> write` | **MUST split** into separate TLA+ actions exposing intermediate state (catches TOCTOU). |
| Concurrent multi-variable publication | **MUST split** local writes vs. shared publication, or hand off to `loom`/CBMC. |
| Shared serial executor, single-thread event loop, or held lock | **MUST serialize** co-hosted actors in one domain; blocking stalls siblings. |
| Buffered / batched write queue vs. transport flush | **MUST split** `EnqueueWriteBuffer` and `FlushToTransport` before `WaitNextEvent`. |
| `1-to-N` entity multiplexing over bounded `M`-worker pool | **MUST model** `M < N` worker permits explicitly to expose saturation/HOL blocking. |
| Outermost entry/wrapper vs. internal helper | **MUST route** calls through outermost entry/wrapper. |
| Async `await`, queue push/pop, RPC send/recv, callback reg/fire | **MUST split** submit and completion and model loss/reorder/partial failure. |
| State persistence vs. external notification/reply | **MUST split** so crash/restart can occur in between. |
| Teardown / detach (`Drain-Before-Free`) | **MUST split** `StopAdmission / SignalCancel`, `InFlightCallback`, `DrainJoin`, `FreePool`. |
| Local timeouts vs. wall-clock / remote timestamps | **MUST model** wall-clock jumps independently; timeouts depend only on monotonic ticks. |
| Queue/ring backpressure & lossy streams | **MUST forbid** silent drops on control queues; count drops explicitly on lossy rings. |
| Multi-step `k/N` initialization vs. partial failure | **MUST model** unwinding `1..k-1` in reverse without clobbering active siblings. |
| Decoupled IPC / device-host version/capability negotiation | **MUST model** mismatch and unknown TLV ingress with fail-closed rejection. |
| Timeout, cancel, error return, reset/reconfig | **MUST model** on equal footing with happy path. |
| Payload bytes, logging/metrics, pure helpers | **Abstract away** (or `SYMMETRY`) to prevent state explosion. |

### 4.2 Small-Scope Minimum Bounds

| Bug Class Under Audit | Minimum Non-Trivial Bound | Rationale |
| :--- | :--- | :--- |
| Concurrency race / mutual exclusion / lock ordering | `>= 2` concurrent actors | `1` actor cannot exhibit a race. |
| ABA / stale token / delayed callback re-entry | `>= 3` epochs/generations | `2` states often hide recycled tokens. |
| Capacity / queue / sliding window / eviction | Capacity `C >= 2`, requests `>= C + 1` | Forces saturation, backpressure, wrap, or eviction. |
| Dynamic lifecycle topology | Interleaved `Create/Open`, `Destroy/Close`, `Reconfigure` | Static `Init` hides entry/exit races. |
| Drain-Before-Free teardown / async cancellation | `>= 1` active callback/worker concurrent with shutdown | Exposes premature free. |
| `1-to-N` multiplexed pool / reactor | Entities `N >= M + 1` over workers `M >= 2` | Exposes queueing, starvation, cancel-in-queue. |
| Fixed-width arithmetic / wrap / overflow (Z3) | Exact `QF_BV` bit-width & signedness | Never substitute unbounded `Int`. |
| Multi-regime capability / alignment parameters | Quantify across all valid granularities | One default hides truncation/alignment bugs. |

### 4.3 Assumption Ledger & Lower-Level Handoff

| ID | Model | Category | Assumption / Folded-Out Detail | Code / Contract Evidence | Lower-Level Handoff | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `A1` | `SessionLifecycle` | `environment` | Single-writer loop preserves FIFO enqueue order. | `src/core/loop.rs:88..112` | `N/A` (single-threaded contract) | `backed` |
| `A2` | `SessionLifecycle` | `atomicity` | Claim + generation bump under one mutex (ordering folded out). | `src/core/slot.rs:40..62` | `Acquire/Release audit` + `loom` test | `backed` |
| `A3` | `SessionLifecycle` | `fairness` | Ready worker tasks eventually execute (`WF`). | Runtime scheduler contract | `N/A` (runtime contract) | `contract` |
| `A4` | `SessionLifecycle` | `abstraction` | Internal validation folded into coarse `Reject` step. | `src/gateway/validate.rs:14..48` | Targeted boundary unit test | `backed` |

Status values: `backed`, `contract`, `unbacked`, `drift`.

### 4.4 Bidirectional Traceability (`model <-> code`)

- **Forward (`model -> code`)**: Bind every TLA+ action and key variable to its exact `file:line` span so lock/async refactors surface as `drift`.
- **Reverse (`code -> model`)**: Enumerate all production call sites touching protected state (init, mutate, enforce, unblock, teardown, reconfig) and confirm `>= 1` non-test caller per defended hook.

### 4.5 Five-Way Fidelity Calibration & Red-Flag Veto

1. **Reachability & coverage**: Run `run_tlc.py` (`-coverage 1`, `0` dead actions); verify core recovery milestones are reachable and defended hooks have real production callers.
2. **Counterexample plausibility & `1:1` `_Buggy` kills**: Walk every step of each `*_Buggy*.cfg` trace against real code (impossible step -> under-constrained; missed real bug -> over-constrained).
3. **Bidirectional drift check**: Extract constants/bit-widths/guards directly from source rather than hand-copying literals.
4. **Guard exactness & non-tautology**: Match exact boolean predicates, verify implication polarity (`A => B` vs `B => A`), and test `Advertised(s) => Admissible(s)` over shared fixtures.
5. **Trace conformance (optional)**: Replay key TLC traces as deterministic unit tests.

**Immediate Veto Red Flags**:
- Model written around the bugfix instead of the original concurrent interaction.
- One action spanning a lock release, multi-variable publication, I/O hop, or async boundary.
- Co-serialized actors modeled independently, or paths bypassing outermost wrappers.
- Only `TypeOK`, tautologies, wrong-polarity implications, or Flag-Echo mutations checked.
- `SF` hacks added solely to silence counterexamples, or toy bounds (`Actors=1`, `Capacity=1`, unbounded `Int`).
- Dynamic topology frozen into static `Init`, missing reverse caller audit, or `0` prod callers on defended hooks.
- Claiming `1-to-N` scalability from memory arithmetic alone while spawning `Theta(N)` threads/handles or idle polling timers.
