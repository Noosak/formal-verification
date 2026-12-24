---
name: arch-boundary-audit
description: "Tri-pillar architectural boundary audit combining structural dependency DAG checks, Z3 SMT invariant proofs with source constant anchoring, and TLA+/TLC concurrency model checking with mandatory paired *_Buggy.cfg mutation falsification. Use for explicit boundary audits, major cross-layer refactors, or formal boundary gates. Skip for routine bug fixes or single-file edits."
---

# Tri-Pillar Architectural Boundary Audit

Run for explicit boundary audits, major cross-layer refactors, or formal boundary sign-off. Inherit universal proof hygiene (anti-vacuity, source anchoring, dual-witness falsification, seam handoffs) from `formal-verification`; use `smt-proof-z3` and `protocol-model-checking` for solver syntax.

## 0. Modes & Scope
- **Mode A (Pre-Code ADR Gate)**: Check proposed layer DAG, Z3 invariants, and TLA+ lifecycle/rollback models (`*_Buggy.cfg`) before coding.
- **Mode B (Post-Implementation Gate)**: Audit implemented boundaries anchored to `file:line` spans and native verifier outputs.
- **Skip** routine single-file edits, trivial bug fixes, docs tweaks, and `[Exploratory]` spikes.

## 1. Pillar 1 — Dependency DAG Gate
1. **Layering & Sibling Exclusion**: Enforce `Upper -> Lower` tiers and zero direct/transitive cross-family imports between peers (`A ⊥ B`).
2. **Core Purity**: Lower layers never import upper roles/adapters; public headers never transitively leak raw global config macros, private FFI symbols, or unguarded ABI fields.
3. **5 Anti-Bypass Checks**:
   - Private FFI encapsulation (no raw FFI past public exports).
   - Transitive closure across re-exports and path imports (no laundering).
   - Non-empty parsed edges assertion (fail closed on `0` edges).
   - Strict test/prod separation (treat OR-combined prod/test compile guards such as `#[cfg(any(test, ...))]` as production code).
   - Negative self-tests injecting forbidden edges that MUST fail.
4. **Global Acyclicity**: Prove topological rank (`order(u) > order(v)` per edge `u -> v`) via DAG check and/or Z3.

## 2. Pillar 2 — Boundary Invariants (Z3 SMT)
- Verify `Advertised(s) => Admissible(s)` across all negotiated granularities, ingress `offset + len` bounds, monotonic wrap/deadlines, two-sided guard exactness & polarity (`A => B` vs `B => A`), idempotent triggers, `enter != exit` hysteresis, and `RetryBudget`.
- **Scaling pitfall**: Proving `N * max_payload` buffer math does NOT prove `1-to-N` scaling when threads, handles, or idle timers grow as `Theta(N)`.
- Match exact `QF_BV` widths/signedness; hand off float/quantized/SIMD math to CPU reference parity and `NaN`/`Inf`/subnormal tests.

## 3. Pillar 3 — Concurrent State Machines (TLA+ / TLC)
Verify safety (`TypeOK`, disjoint ownership, epoch fencing, `k/N` rollback, Drain-Before-Free teardown, lossless control vs. counted lossy rings, capability mismatch) and liveness under recurrent faults:
```bash
python3 "<skill_dir>/scripts/run_tlc.py" --spec Spec.tla --config Spec.cfg
```
Enforces `SANY` pass, `distinct_states > 0`, `-coverage 1` with `0` dead actions, and `1:1` `*_Buggy*.cfg` kills. In Mode B, confirm `>= 1` prod caller per defended hook with no self-clobbering overwrite.

## 4. Five Calibration Rules (Modeling Fidelity)
1. **Atomicity & Outer Entry**: Split across lock releases, non-atomic RMW, multi-var publish, async/IO hops, `k/N` init vs. rollback, and cancel/error paths; serialize shared-executor actors; route through outermost wrappers.
2. **Hostile Env & Ledger**: Model recurrent faults (loss, reorder, dup, ABA, cancel, restart, unknown caps); log excluded faults/fairness/seams with `file:line` and lower-level handoffs.
3. **Small-Scope Minimums**: `>= 2` actors, `>= 3` epochs (ABA), `C >= 2` with `>= C + 1` requests, exact `QF_BV` widths, interleaved `Create`/`Destroy`/`Reconfigure`.
4. **Model-Fidelity Checklist**: Verify all five checks: (1) `0` dead actions + reachable recovery + `>= 1` prod caller (Mode B); (2) natural `1:1` `_Buggy.cfg` kills + trace check; (3) `model <-> code` traceability; (4) if-and-only-if guard exactness + `Advertised => Admissible`; (5) optional trace replay.
5. **Veto**: Reject models failing any rule above; see [references/audit-templates.md](./references/audit-templates.md).

## Stop Conditions
- Never ignore `0`-edge scans, swap unbounded `Int` for wrapping bit-vectors, or skip `run_tlc.py`/native `tlc`.
- Emit `[BLOCKED_MISSING_PREREQ]` if a solver is absent, or `[OUT_OF_BOUNDARY]` for unmeasured runtime/physical properties.
