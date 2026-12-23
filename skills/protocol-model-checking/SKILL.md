---
name: protocol-model-checking
description: "Short pitfall card for TLA+/TLC concurrent protocols, Rust loom/kani/proptest, and C CBMC bounded model checking."
---

## Pitfalls & Red Lines
- Start tiny (`MaxItems = 2..3`, `WindowSize = 2`, `>= 3` epochs for ABA); most races trigger at small bounds.
- Split async dispatch into dequeue (unlocked) -> callback (locked); model loss, reorder, duplication, and `k/N` partial-init rollback.
- Pair every `Enable*`/`Fix*` toggle `1:1` with a natural failing `*_Buggy.cfg`; ban Flag-Echo mutations (`IF guard THEN safe ELSE bad' = TRUE`).
- Never add `SF` fairness hacks solely to pass liveness or disable actions with `FALSE /\`.
- Always run TLC with `-coverage 1` (zero dead actions) and CBMC with `--unwinding-assertions` so truncated unwinds fail loudly.
- Check folded-out memory-ordering seams with `loom`, `kani`, or targeted tests.

## Native Tools & Authoritative Sources
- Native `tlc -cleanup -workers auto -coverage 1 -config Spec.cfg Spec.tla`.
- Rust: `loom`, `proptest`, `cargo kani`.
- C/C++: `cbmc verify_*.c target.c --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --unwind 8 --unwinding-assertions`.

## Stop Boundaries
- Bounded models prove only up to configured bounds and modeled atomicity; emit `[BLOCKED_MISSING_PREREQ]` when TLC/Kani/CBMC is absent.
