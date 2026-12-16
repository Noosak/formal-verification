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
3. **Model dynamic lifecycles & reverse-enumerate unblock triggers**: Whenever participants, sessions, or resources can enter, exit, or reconfigure dynamically, model `Create/Open`, `Destroy/Close`, and `Reconfigure` interleaved with active/constrained states instead of freezing topology into static `Init`. Reverse-enumerate *all* source paths that create, mutate, enforce, or unblock a protected state so none bypass the model.
4. **Model hostile/recurrent faults & verify cross-machine non-interference**: Explicitly model non-deterministic loss, reorder, duplication, partial reset, arbitrary scheduling across concurrent actors/cores, and recurrent faults so liveness under `WF_vars(Next)` cannot pass vacuously by assuming "faults eventually cease forever". When multiple state machines share mutable state or resource budgets, assert non-interference so transitions in one machine cannot break invariants or starve progress in another.
5. **Hand off folded-out abstraction seams**: Explicitly assign intra-action details folded out of TLA+ (memory ordering, sub-object offsets, internal branch order) to `loom`, `CBMC`, or targeted unit tests so coarse-model safety closes cleanly down to implementation semantics.
6. **Run TLC**: Invoke `tlc` / `sany` from `PATH`, `java -cp "$TLA2TOOLS_JAR" tlc2.TLC`, or the portable zero-dependency runner `run_tlc.py` (auto-discovers Java + `tla2tools.jar` or `tlc` in `PATH`):
   ```bash
   tlc -cleanup -workers auto -coverage 1 -config Spec.cfg Spec.tla
   ```
   When TLC prints a counterexample trace, extract the minimal step sequence and write a deterministic unit test reproducing that exact interleaving in the real codebase.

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
