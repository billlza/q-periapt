#!/usr/bin/env python3
"""Check every rule premise of the unbounded counter-history induction.

This is a source-derived structural audit of the induction proof in README.md,
not an enumerated finite-state test and not a Tamarin proof certificate.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import sys

BASE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    '_q_periapt_symbolic_counter_source', BASE / 'complete_ground_queries.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load complete symbolic witness source')
complete = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = complete
SPEC.loader.exec_module(complete)
gt = complete.gt


def main():
    data = (BASE / 'frozen/reference.spthy').read_bytes()
    model = gt.Model(data)
    one = gt.Expr('nat', 1)
    rows = []
    classes = {
        'Setup': 'initial',
        'Application_Message': 'increment',
        'Final_Reservation_7': 'preserve',
        'Receipt_Reservation_9': 'preserve',
        'Final_Commit_8': 'advance-epoch',
        'Receipt_Commit_0': 'advance-epoch',
    }
    for name, rule in model.rules.items():
        left = [f for f in rule.left if f.name == 'SendState']
        right = [f for f in rule.right if f.name == 'SendState']
        counter = [f for f in rule.actions if f.name == 'CounterState']
        messages = [f for f in rule.actions if f.name == 'Message']
        assert all(not f.persistent for f in left + right)
        kind = classes.get(name, 'irrelevant')
        if kind == 'irrelevant':
            assert not left and not right and not counter and not messages, name
        elif kind == 'initial':
            assert not left and len(right) == len(counter) == 2 and not messages
            sid = gt.Expr('var', '~sid')
            assert gt.Fact(False, 'Fr', (sid,)) in rule.left
            assert {f.args[1] for f in right} == {gt.Expr('public', 'A'), gt.Expr('public', 'B')}
            assert all(f.args[0] == sid and f.args[2] == one and f.args[6] == one for f in right)
        else:
            assert len(left) == len(right) == 1
            old, new = left[0].args, right[0].args
            assert len(old) == len(new) == 7 and old[:2] == new[:2]
            if kind == 'preserve':
                assert old == new and len(counter) == 1 and not messages
            elif kind == 'advance-epoch':
                assert new[2] == gt.Expr('fun', '%+', (old[2], one))
                assert old[2].kind == 'var' and old[2].name.startswith('%')
                assert new[6] == one and len(counter) == 1 and not messages
            else:
                assert kind == 'increment'
                assert old[:6] == new[:6]
                assert new[6] == gt.Expr('fun', '%+', (old[6], one))
                assert old[6].kind == 'var' and old[6].name.startswith('%')
                assert len(counter) == len(messages) == 1
                assert messages[0].args[:3] == (old[0], old[2], old[1])
        expected_counter = [gt.Fact(False, 'CounterState', (f.args[0], f.args[1], f.args[2], f.args[6]))
                            for f in right] if kind in ('initial', 'increment', 'advance-epoch', 'preserve') else []
        assert counter == expected_counter, name
        rows.append({'rule': name, 'class': kind, 'linear_send_inputs': len(left),
                     'linear_send_outputs': len(right), 'counter_events': len(counter),
                     'message_events': len(messages), 'obligations_checked': True})
    assert len(rows) == 20
    result = {
        'reference_sha256': hashlib.sha256(data).hexdigest(),
        'all_20_rule_schemas_checked': True,
        'induction_statement': 'CounterState(s,q,e,k)@t implies k = 1 + number of Message(s,e,q,_,_) events at times <= t',
        'live_state_statement': 'For each created session and role there is exactly one live SendState, with the same counter-history invariant',
        'induction_dependencies': ['global freshness of Fr', 'linear multiset rewriting', 'positive natural-number arithmetic'],
        'scope': 'All finite traces, arbitrary sessions, messages and epochs; structural induction with audited rule premises',
        'finite_enumeration': False, 'tamarin_proof': False,
        'rule_classes': rows,
    }
    (BASE / 'counter_induction.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'rule_classes'}, indent=2))


if __name__ == '__main__':
    main()
