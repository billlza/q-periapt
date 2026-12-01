# Peer acceptance and responder recovery

For one original responder slot, can a peer accept a response that the responder
can reproduce after restarting, even when the complete Ready wire has yet to
reach disk? The model proves this conditional property by induction. A separate
property places the local API return after the Ready commit.

The model treats a plan as the original slot, selected body, pending root and
signature reservation together. Their domain is unbounded. The journal can
install the first retained plan once. A required Witness must have committed
that same pending plan. Reopening admits the original owner with current
authority. The signer reads the installed plan and deterministic replay maps
it to the original wire. Peer acceptance observes a wire emitted by that
signer and has no access to the responder's phase. Escaped wires can survive a
crash while the local process is closed. These assumptions scope the result to
trusted storage, authenticated original-slot selection and the isolated signer.
Signer compromise, forged network inputs, rollback of the trusted store and
computational message secrecy require their own models.

| Transition | Corresponding implementation or observation |
| --- | --- |
| Prepare, Witness, install phase 5 | The trusted journal persists the selected body, pending root and signing reservation using its original write intent. A lost Witness reply can be reconciled with the exact original command. |
| Sign, peer accept | The signing endpoint checks the selected plan and current authority. The observed peer accepted the selected signed wire before Ready. |
| Save Ready, return, reopen | Phase 6 retains the complete wire before returning through the local API. The observed phase-5 restart reproduced the complete 4,714-byte response. |

The inductive checks cover every modeled finite interleaving. Two satisfiable
execution witnesses exercise early peer acceptance followed by restart and
local return, including a committed Witness with a lost reply. The real local
and Witness process observations are independently replayable in the
[pinned Stage 4 study](../stage4/README.md). This correspondence uses its
specific implementation and trust boundaries.

Run from the repository root with Python 3.11+ and `z3-solver==5.4.1.0`.
The original run used 4.16.0.0. Both pinned solvers gave the same six
unsatisfiable obligations and two satisfiable execution witnesses.
[Original observations](../review/evidence/phase5.json) · [Updated solver observations](../review/evidence/phase5-z3-5.4.1.json)

```sh
python3 research/continuity-persistence-030/phase5/selection.py
```

Each counterexample search for an inductive obligation must return `unsat`.
Both concrete schedules must return `sat`. A solver error or `unknown` fails
the checker.
