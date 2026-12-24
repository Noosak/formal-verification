---
name: protocol-model-checking
description: "Concurrent protocol and bounded code model-checking workflow using TLA+/TLC (for protocol, concurrency, and resource-handoff interleavings), Rust Kani/Loom/proptest, and C CBMC. Use when verifying sliding-window protocols, lock-free handoffs, resource ownership lifecycles, deadlock freedom, or bounded panic/memory safety."
---

# Protocol & Bounded Code Model Checking

Use this skill when bugs hide in **interleavings, reordering, retries, or resource lifecycles**. Universal proof hygiene (anti-vacuity, source anchoring, dual-witness falsification, reporting format) lives in `formal-verification`; this card covers tool-specific modeling traps and native commands.

## 1. TLA+ / TLC Modeling Pitfalls & Commands

Best for: sliding-window transport, resource borrow/return ownership, producer/consumer handoffs, packet loss/duplication/reordering, reconnect/reset races, deadlock and liveness.

1. **Keep the state space tiny first**: Start with small constants (`MaxItems = 2..3`, `WindowSize = 2`, `MaxSeq = 4`, `MaxRetransmits = 2`) — most protocol races manifest at `N = 2` or `3`.
2. **Core safety invariants (`INVARIANT`)**:
   - `TypeOK`: every variable stays in its legal domain.
   - **Ownership uniqueness**: pending, in-flight, and free sets are pairwise disjoint and their union equals `0..MaxItems-1`.
   - **No ghost/duplicate completion**: every completed sequence number was sent and not yet retired.
   - **No leak**: cancelled or timed-out entries always return to the free set.
3. **High-risk TLA+ modeling idioms**:
   - Split async dispatch into unlocked dequeue -> locked callback while keeping re-arm and stop/cancel actions enabled.
   - Model an explicit pending count and monotonic sequence-number comparison before clearing dirty state, instead of a single boolean busy flag or unconditional clear.
   - Update per-endpoint lazy-restore dirty state at the lowest shared I/O or register choke point (including raw passthrough paths) so state changes cannot bypass tracking.
   - If a framed stream ring buffer stays open across pause/resume/reconfig transitions, model partially consumed frame headers (`1..hdr_len-1` bytes) across those transitions.
   - Model recurrent loss, reorder, duplication, partial completion-reset failures, and non-interference on shared budgets so `WF_vars(Next)` liveness is non-vacuous.
4. **Mutation & coverage discipline**:
   - Verify every mutation config (`*_Buggy*.cfg`) on disk is executed and fails as expected, with zero unexecuted orphan mutation files.
   - Never add `SF` fairness hacks solely to pass liveness or disable actions with `FALSE /\`.
5. **Native execution**:
   ```bash
   python3 "<arch-boundary-audit-dir>/scripts/run_tlc.py" --spec Spec.tla --config Spec.cfg
   # or directly via native TLC:
   tlc -cleanup -workers auto -coverage 1 -config Spec.cfg Spec.tla
   ```

## 2. Rust Code-Level Checkers (`loom`, `proptest`, `kani`)
- **`loom`** (`cargo test`): Exhaustively permutes atomic/mutex thread interleavings under C11/Rust memory ordering (`Acquire`/`Release`/`SeqCst`). Ideal for lock-free rings, slot allocators, and atomic state flags.
- **`proptest`**: Property-based shrinking for parser/codec round-trips and randomized state-machine command sequences against a reference model.
- **`kani` (`cargo kani`)**: Bounded model checker on real Rust MIR; write small `#[cfg(kani)] #[kani::proof]` harnesses with `#[kani::unwind(N)]` isolating pure state/codec modules from OS/FFI I/O.

## 3. C / C++ Bounded Model Checking (`cbmc`)
Best for embedded C packet parsers, ring buffers, DMA/slot tables, and pointer arithmetic. Write `verify_*.c` with `__CPROVER_assume(...)` and `__CPROVER_assert(...)`, then run:
```bash
cbmc verify_parser.c target.c --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --unwind 8 --unwinding-assertions
```
**Always pass `--unwinding-assertions`** so CBMC fails loudly if loop unwinding was too small to cover all paths.

## Boundary & Stop Conditions
- **Scope**: Proves interleavings only up to configured `MaxItems`/`unwind` under modeled atomicity, never wall-clock timing or unbounded heap behavior.
- **Forbidden wrong defaults**: Never add `SF` fairness hacks, disable actions with `FALSE /\`, or drop CBMC `--unwinding-assertions`.
- **Fail-closed stop**: Emit `[BLOCKED_MISSING_PREREQ]` / `PARTIAL / UNVERIFIED` when TLC, Kani, or CBMC is unavailable.
