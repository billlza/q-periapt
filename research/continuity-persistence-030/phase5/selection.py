# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Induction over one original responder slot in the Stage 4 signing boundary."""
import argparse
from dataclasses import dataclass, fields, replace
import json

import z3


Plan = z3.DeclareSort("OriginalSlotBodyRootAndSignatureReservation")
Wire = z3.DeclareSort("SignedResponse")
sign = z3.Function("replay_original_signature", Plan, Wire)


def optional(name, sort):
    typ = z3.Datatype(name)
    typ.declare("empty")
    typ.declare("some", ("value", sort))
    return typ.create()


P = optional("RetainedPlan", Plan)
W = optional("ObservedWire", Wire)


@dataclass(frozen=True)
class State:
    live: object
    pending: object
    head: object
    selected: object
    escaped: object
    ready: object
    accepted: object
    returned: object

    @classmethod
    def symbolic(cls, prefix):
        types = (z3.BoolSort(), P, P, P, W, W, W, W)
        return cls(*(z3.Const(f"{prefix}_{field.name}", typ) for field, typ in zip(fields(cls), types)))

    def equals(self, other):
        return z3.And(*(getattr(self, f.name) == getattr(other, f.name) for f in fields(self)))


initial = State(True, P.empty, P.empty, P.empty, W.empty, W.empty, W.empty, W.empty)


def emitted(s):
    return W.some(sign(P.value(s.selected)))


def transitions(s, witnessed, plan, authority):
    pending = P.is_some(s.pending)
    selected = P.is_some(s.selected)
    live = z3.And(s.live, authority)
    return {
        "prepare": (z3.And(live, s.pending == P.empty, s.selected == P.empty),
                    replace(s, pending=P.some(plan))),
        "witness": (z3.And(live, witnessed, pending, z3.Or(s.head == P.empty, s.head == s.pending)),
                    replace(s, head=s.pending)),
        "install5": (z3.And(live, pending, s.selected == P.empty, z3.Implies(witnessed, s.head == s.pending)),
                     replace(s, selected=s.pending, pending=P.empty)),
        "sign": (z3.And(live, selected), replace(s, escaped=emitted(s))),
        "save6": (z3.And(live, selected, W.is_some(s.escaped)), replace(s, ready=s.escaped)),
        "peer": (W.is_some(s.escaped), replace(s, accepted=s.escaped)),
        "return": (z3.And(live, W.is_some(s.ready)), replace(s, returned=s.ready)),
        "crash": (s.live, replace(s, live=False)),
        "reopen": (z3.And(z3.Not(s.live), authority), replace(s, live=True)),
    }


def invariant(s, witnessed):
    chosen = P.is_some(s.selected)
    return z3.And(
        z3.Implies(chosen, s.pending == P.empty),
        z3.Implies(z3.Not(witnessed), s.head == P.empty),
        z3.Implies(z3.And(witnessed, chosen), s.head == s.selected),
        z3.Implies(z3.And(P.is_some(s.head), z3.Not(chosen)), s.head == s.pending),
        *(z3.Implies(W.is_some(value), z3.And(chosen, value == emitted(s)))
          for value in (s.escaped, s.ready, s.accepted, s.returned)),
        z3.Implies(W.is_some(s.returned), s.returned == s.ready),
    )


def verify():
    before = State.symbolic("before")
    after = State.symbolic("after")
    witnessed, authority = z3.Bools("witnessed current_authority")
    plan = z3.Const("request", Plan)
    actions = transitions(before, witnessed, plan, authority)
    step = z3.Or(*(z3.And(guard, after.equals(result)) for guard, result in actions.values()))
    checks = {}

    def check(label, expected, *constraints):
        solver = z3.Solver()
        solver.add(*constraints)
        actual = solver.check()
        if actual != expected:
            raise ValueError(f"{label}: expected {expected}, got {actual}; {solver.sexpr()}")
        checks[label] = str(actual)

    inv = invariant(before, witnessed)
    check("initial invariant", z3.unsat, z3.Not(invariant(initial, witnessed)))
    check("inductive step", z3.unsat, inv, step, z3.Not(invariant(after, witnessed)))
    check("first selection is immutable", z3.unsat, inv, step,
          P.is_some(before.selected), before.selected != after.selected)
    check("accepted wire survives a crash", z3.unsat, inv, step, W.is_some(before.accepted),
          z3.Or(after.selected == P.empty, before.accepted != emitted(after)))
    check("public return follows Ready", z3.unsat, inv, step,
          W.is_some(after.returned), after.returned != after.ready)
    reopen_guard, reopened = transitions(before, witnessed, plan, True)["reopen"]
    sign_guard, replayed = transitions(reopened, witnessed, plan, True)["sign"]
    check("authorized reopen can reproduce a previously accepted wire", z3.unsat,
          inv, z3.Not(before.live), W.is_some(before.accepted),
          z3.Not(z3.And(reopen_guard, sign_guard, replayed.escaped == before.accepted)))

    for mode in (False, True):
        path = ["prepare"] + (["witness", "crash", "reopen"] if mode else [])
        path += ["install5", "sign", "peer", "crash", "reopen", "sign", "save6", "return"]
        current = initial
        conditions = []
        for name in path:
            guard, current = transitions(current, mode, plan, True)[name]
            conditions.append(guard)
            if name == "peer":
                conditions.extend([W.is_some(current.accepted), current.ready == W.empty])
        check("accept before Ready and recover " + ("witnessed" if mode else "local"),
              z3.sat, *conditions, current.returned == current.accepted)
    return {"solver": z3.get_version_string(), "checks": checks}


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(verify(), indent=2))
