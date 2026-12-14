---- MODULE TokenLease ----
EXTENDS Naturals

CONSTANTS Actors, MaxGen, EnableGuard

VARIABLES owner, gen, heldGen, staleReleaseSeen

vars == <<owner, gen, heldGen, staleReleaseSeen>>

TypeOK ==
    /\ owner \in Actors \cup {"FREE"}
    /\ gen \in 0..MaxGen
    /\ heldGen \in [Actors -> 0..MaxGen]
    /\ staleReleaseSeen \in BOOLEAN

Init ==
    /\ owner = "FREE"
    /\ gen = 0
    /\ heldGen = [a \in Actors |-> 0]
    /\ staleReleaseSeen = FALSE

Acquire(a) ==
    /\ owner = "FREE"
    /\ gen < MaxGen
    /\ owner' = a
    /\ gen' = gen + 1
    /\ heldGen' = [heldGen EXCEPT ![a] = gen + 1]
    /\ UNCHANGED staleReleaseSeen

ForceReclaim ==
    /\ owner # "FREE"
    /\ owner' = "FREE"
    /\ UNCHANGED <<gen, heldGen, staleReleaseSeen>>

Release(a) ==
    /\ heldGen[a] > 0
    /\ IF EnableGuard
       THEN /\ IF owner = a /\ heldGen[a] = gen
               THEN owner' = "FREE"
               ELSE UNCHANGED owner
            /\ UNCHANGED staleReleaseSeen
       ELSE /\ IF owner # "FREE"
               THEN /\ owner' = "FREE"
                    /\ staleReleaseSeen' = (staleReleaseSeen \/ (heldGen[a] # gen) \/ (owner # a))
               ELSE /\ UNCHANGED owner
                    /\ UNCHANGED staleReleaseSeen
    /\ heldGen' = [heldGen EXCEPT ![a] = 0]
    /\ UNCHANGED gen

Quiescent ==
    /\ gen = MaxGen
    /\ owner = "FREE"
    /\ \A a \in Actors : heldGen[a] = 0
    /\ UNCHANGED vars

Next ==
    \/ \E a \in Actors : Acquire(a)
    \/ ForceReclaim
    \/ \E a \in Actors : Release(a)
    \/ Quiescent

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

NoStaleRelease == ~staleReleaseSeen
====
