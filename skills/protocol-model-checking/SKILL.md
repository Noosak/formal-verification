---
name: protocol-model-checking
description: "Concurrent protocol and bounded code model-checking workflow using TLA+/TLC (for protocol, concurrency, and resource-handoff interleavings), Rust Kani/Loom/proptest, and C CBMC. Use when verifying sliding-window protocols, lock-free handoffs, resource ownership lifecycles, deadlock freedom, or bounded panic/memory safety."
---

# Protocol & Bounded Code Model Checking

Use this skill when bugs hide in **interleavings, reordering, retries, or resource lifecycles** rather than pure arithmetic.

## 1. TLA+ / TLC for protocols, concurrent handoffs & state machines

Best for: sliding-window transport, resource borrow/return ownership, producer/consumer handoffs, packet loss/duplication/reordering, reconnect/reset races, deadlock and liveness.

### Modeling discipline
1. **Keep the state space tiny first.** Start with small constants (`MaxItems = 2..3`, `WindowSize = 2`, `MaxSeq = 4`, `MaxRetransmits = 2`). Almost all protocol races manifest at `N = 2` or `N = 3`.
2. **State crisp safety invariants (`INVARIANT`)**:
   - **TypeOK**: Every variable stays within its legal domain.
   - **Ownership uniqueness**: No resource ID is simultaneously owned by two actors (e.g. pending queue, in-flight window, and free set are pairwise disjoint, and their union equals `0..MaxItems-1`).
   - **No ghost/duplicate completion**: Every acknowledged/completed sequence number was actually sent and not yet retired.
   - **Deadline monotonicity / no leak**: Cancelled or timed-out entries always return to the free set.
3. **Model dynamic lifecycles, topology & outer-entry paths**:
   - Interleave admission, recovery, teardown, and reconfiguration; match serialization domains and route through outermost entries.
   - Split async dispatch into dequeue (unlocked) -> callback (locked) while keeping `Rearm`/`Stop` enabled.
   - For async worker queues or coalescing persistence, model `pending_count` occupancy and monotonic `write_seq` vs `flushed_seq` compare-clear instead of a single boolean `busy`/`clear_dirty()`.
   - For lazy state-restoration shadow flags (`used`/`dirty`), update them at the single lowest transport/register choke point (covering raw passthrough ops) keyed per target/endpoint. For framed byte streams over an SPSC ring kept open across pause/resume/reconfig, model partial-header consumption (`1..hdr_len-1` bytes).
4. **Model hostile/recurrent faults & non-interference**: Explicitly model loss, reorder, duplication, partial failure on completion-dependent state resets, arbitrary scheduling across independent domains, and recurrent faults so liveness under `WF_vars(Next)` is non-vacuous. Assert non-interference whenever state machines share mutable state or budgets.
5. **Verify `1:1` anti-flag-echo mutations & hand off seams**:
   - Pair every `Enable*`/`Fix*`/`Enforce*` (`= FALSE`) and `BUG_*` (`= TRUE`) toggle `1:1` with a distinct, non-no-op `*_Buggy*.cfg` mutation that fails naturally (never Flag-Echo `IF guard THEN safe ELSE bad' = TRUE`).
   - Require `on_disk_buggy_cfgs == executed_mutations == killed_mutations` with zero orphan `*_Buggy*.cfg` files; static lint never substitutes for TLC execution counts.
   - Hand off folded-out seams to `loom`, `CBMC`, or unit tests.
6. **Run TLC + static unreferenced-action gate**: Run `run_tlc.py` (enforces zero unreferenced `.tla` action operators omitted from `Spec`/`Next`, `-coverage 1`, and parallel `_Buggy` kills) or `tlc`:
   ```bash
   tlc -cleanup -workers auto -coverage 1 -config Spec.cfg Spec.tla
   ```
   Turn every TLC counterexample trace into a deterministic unit test in the real codebase.

## 2. Rust code-level verification (`kani`, `loom`, `proptest`)

Choose the lightest tool that proves the target property:
- **`loom`** (pure Rust crate, runs with `cargo test` — zero external toolchain): Exhaustively permutes all valid atomic/mutex thread interleavings under C11/Rust memory ordering (`Acquire`/`Release`/`SeqCst`). Ideal for lock-free rings, slot allocators, and atomic state flags.
- **`proptest`** (property-based testing with shrinking): Fast bridge for parser/codec round-trip invariants and randomized state-machine command sequences against a reference model.
- **`kani` (`cargo kani`)** (bounded model checker on real Rust MIR):
  - Write small `#[cfg(kani)] #[kani::proof]` harnesses with bounded `#[kani::unwind(N)]`.
  - Proves absence of panics, integer overflow, out-of-bounds indexing, and custom `assert!()` invariants across all symbolic inputs up to bound `N`.
  - Keep harnesses isolated from OS/FFI I/O by stubbing or testing the pure core state/codec module directly.

## 3. C / C++ bounded model checking (`cbmc`)

Best for: embedded C packet parsers, ring buffers, DMA/slot tables, and pointer arithmetic.
- Write a minimal harness `verify_*.c` using `__CPROVER_assume(...)` for valid preconditions and `__CPROVER_assert(...)` for invariants.
- Run with pointer, bounds, and undefined-behavior checks enabled:
  ```bash
  cbmc verify_parser.c target.c --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --unwind 8 --unwinding-assertions
  ```
- **Always pass `--unwinding-assertions`** so CBMC fails loudly if loop unwinding was too small to cover all executions (prevents false green proofs!).

## 4. Closing the loop

Never stop at "model passed" or "counterexample found":
- If a **counterexample** is found -> reproduce it against the real code first, fix the root cause, re-run both the model/checker and the real regression test.
- If **proved within bounds** -> explicitly report the exact bounds (`MaxItems`, `unwind`, memory model), lower-level handoffs for folded-out seams, and any unmodeled external boundaries.

## Boundary & Stop Conditions

- **Out of boundary**: Bounded TLA+/TLC, Kani, Loom, and CBMC prove interleavings only up to configured `MaxItems`/`unwind` under modeled atomicity, not physical wall-clock timing, analog noise, or unbounded heap behavior.
- **Forbidden wrong defaults**: Never add `SF` fairness hacks solely to pass liveness, disable actions with `FALSE /\`, write `Flag-Echo` mutations, drop CBMC `--unwinding-assertions`, or substitute static lint for TLC runs.
- **Fail-closed stop**: Emit `[BLOCKED_MISSING_PREREQ]` / `PARTIAL / UNVERIFIED` when TLC/Kani/CBMC is unavailable, and `[ESCALATE_TO_PLANNER]` on first-time or vacuous spec redesigns.
