---
name: protocol-model-checking
description: "Concurrent protocol and bounded code model-checking workflow using TLA+/TLC (for protocol, concurrency, and resource-handoff interleavings), Rust Kani/Loom/proptest, and C CBMC. Use when verifying sliding-window protocols, lock-free handoffs, resource ownership lifecycles, deadlock freedom, or bounded panic/memory safety."
---

# Protocol & Bounded Code Model Checking

Use this skill when bugs hide in **interleavings, reordering, retries, or resource lifecycles** rather than pure arithmetic.

## 1. TLA+ / TLC for protocols, concurrent handoffs & state machines

Best for: sliding-window transport, resource borrow/return ownership, producer/consumer handoffs, packet loss/duplication/reordering, reconnect/reset races, deadlock and liveness.

### Modeling discipline
1. **Keep the state space tiny first.** Start with small constants (`MaxSlots = 2..3`, `WindowSize = 2`, `MaxSeq = 4`, `MaxRetransmits = 2`). Almost all protocol races manifest at `N = 2` or `N = 3`.
2. **State crisp safety invariants (`INVARIANT`)**:
   - **TypeOK**: Every variable stays within its legal domain.
   - **Ownership uniqueness**: No slot ID is simultaneously owned by two actors (e.g. TX queue, in-flight window, and free pool are pairwise disjoint, and their union equals `0..MaxSlots-1`).
   - **No ghost/duplicate completion**: Every acknowledged/completed sequence number was actually sent and not yet retired.
   - **Deadline monotonicity / no leak**: Cancelled or timed-out slots always return to the free pool.
3. **Model hostile & periodic-disturbance environments explicitly**: Non-deterministic packet drop, reorder, duplicate delivery, partial reset, arbitrary scheduling across concurrent actors/cores, and **bounded-period mild disturbances** (e.g. 1 transient retry every $K$ steps) so liveness catches hard-reset recovery lockouts instead of passing vacuously under "disturbances eventually stop" weak fairness.
4. **Check liveness (`PROPERTY`) with fairness (`WF_vars(Next)`)**: e.g. `<> (in_flight = {})` under bounded loss, verifying no deadlock or permanent starvation. Also verify **coupled-loop non-interference** when two state machines share a queue or budget (e.g. a drain/catch-up or flush-breaker state must not simultaneously trigger congestion backoff or wind up an independent drift controller).
5. **Run TLC**: Invoke `tlc` / `sany` from `PATH`, `java -cp "$TLA2TOOLS_JAR" tlc2.TLC`, or the portable zero-dependency runner `run_tlc.py` (auto-discovers Java + `tla2tools.jar` or `tlc` in `PATH`):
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
- If **proved within bounds** -> explicitly report the exact bounds (`MaxSlots`, `unwind`, memory model) and any unmodeled external boundaries.
