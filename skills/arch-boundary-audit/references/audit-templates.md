# Formal Boundary Templates (Native Solvers)

Concise starter patterns for native Z3 and TLA+/TLC verification inside project repos.

## 1. Z3 `QF_BV` Wrap & Bounds Check (Anti-Vacuity First)

Always run `check_vacuity=True` via `z3_smt` (`prove_property`) or native `z3`
(add an `@expect-sat` check on assumptions before `(not property)` `UNSAT`).

```smt2
(declare-const off (_ BitVec 32))
(declare-const len (_ BitVec 32))
(declare-const cap (_ BitVec 32))
(assert (bvule len cap))
(assert (bvule off (bvsub cap len)))
; Property: off + len does not wrap and stays <= cap
(assert (not (and (bvuge (bvadd off len) off) (bvule (bvadd off len) cap))))
(check-sat) ; expected: unsat
```

## 2. TLA+ `1:1` Paired Toggle & Anti-Flag-Echo Pattern

```tla
CONSTANTS MaxItems, EnableGuard

ReleaseItem(actor, id, gen) ==
    /\ IF EnableGuard
       THEN itemGen[id] = gen
       ELSE TRUE
    /\ itemState' = [itemState EXCEPT ![id] = "free"]
```

- Positive config (`Spec.cfg`): `EnableGuard = TRUE` (`0` errors, `distinct_states > 0`, `-coverage 1`).
- Negative config (`Spec_Buggy.cfg`): `EnableGuard = FALSE` (must violate target invariant naturally).
