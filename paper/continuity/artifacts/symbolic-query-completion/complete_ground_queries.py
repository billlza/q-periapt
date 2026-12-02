#!/usr/bin/env python3
"""Construct and check the exact eleven retained existential propositions.

This is a complete concrete trace witness, not a Tamarin search certificate.
All transition semantics are parsed from the unchanged archived theory.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import sys

BASE = Path(__file__).resolve().parent


def load_source(name, filename):
    """Load the exact retained source without changing import-path precedence."""
    spec = importlib.util.spec_from_file_location(name, BASE / filename)
    if spec is None or spec.loader is None:
        raise ImportError('cannot load retained symbolic source: ' + filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


load_source('evidence_io', 'frozen/evidence_io.py')
contract = load_source('continuity_multi_epoch_search', 'frozen/continuity_multi_epoch_search.py')
gt = load_source('ground_trace', 'frozen/ground_trace.py')

SOURCE = (BASE / 'frozen/reference.spthy').read_bytes()
THEORY = contract.theory(SOURCE)
CLEAN = contract.uncomment(SOURCE.decode())
TARGETS = [q.name for q in THEORY.queries if q.mode == 'exists-trace'
           and q.name != 'initial_epoch_traffic_advances_counter_is_executable']
assert len(TARGETS) == 11


def select(name):
    model = gt.Model(SOURCE)
    model.query = THEORY.by_name[name]
    header = next(h for h in contract._HEADER.finditer(CLEAN) if h[1] == name)
    model.formula_text = CLEAN[header.end():CLEAN.index('"', header.end())]
    assert tuple(contract._TOKEN.findall(model.formula_text)) == model.query.formula
    return model


def conjuncts(formula):
    if formula[0] == 'and':
        yield from conjuncts(formula[1])
        yield from conjuncts(formula[2])
    else:
        yield formula


def infer_assignment(execution):
    """Unify only the positive event conjuncts; check the ENTIRE formula after.

    In particular, negation and universally guarded snapshot conditions are
    never dropped or inferred from the constructive schedule.
    """
    checker = gt.FormulaCheck(execution)
    assert checker.formula[0] == 'exists'
    patterns = [f for f in conjuncts(checker.formula[2]) if f[0] == 'event']
    environments = [{}]
    for pattern in patterns:
        environments = [matched for env in environments
                        for matched in checker.event_matches(pattern, env)]
        gt.require(environments, f'No satisfying event assignment: {pattern}')
        gt.require(len(environments) < 10000, 'Unexpected ambiguous witness')
    assignments = [{name: env[name] for name in checker.formula[1]} for env in environments]
    valid = [env for env in assignments if checker.evaluate(checker.formula[2], env)]
    gt.require(valid, 'The complete quantified formula is false')
    checker.check(valid[0])
    return valid[0]


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def certificate(execution, label):
    return {'source_sha256': gt.SOURCE_SHA, 'trace': label,
            'scope': 'Exact finite multiset-rewriting witness; not a Tamarin proof.',
            'nodes': execution.arena.nodes, 'steps': execution.steps,
            'outputs': execution.outputs,
            'events': [[t, f.name, list(f.args)] for t, f in execution.events]}


def initial_counterexample():
    name = 'initial_epoch_counter_is_zero'
    execution = gt.Execution(select(name))
    a = execution.arena
    sa = execution.fire('Identity_Key')['~signer']
    sb = execution.fire('Identity_Key')['~signer']
    wa = execution.fire('Storage_Key')['~wrapping']
    wb = execution.fire('Storage_Key')['~wrapping']
    execution.deliver({'public': 'counterexample-context'})
    sid = execution.fire('Setup', {'sa': sa, 'sb': sb, 'wa': wa, 'wb': wb})['~sid']
    execution.fire('Application_Message', {'s': sid, 'role': a.public('A'), '%epoch': a.natural(1)})
    t, event = execution.unique_event('CounterState', [sid, a.public('A'), a.natural(1), a.natural(2)])
    assignment = {'s': ('term', sid), 'role': ('term', a.public('A')),
                  '%counter': ('term', event.args[3]), '#produced': ('time', t)}
    checker = gt.FormulaCheck(execution)
    assert checker.formula[0] == 'forall'
    assert set(assignment) == set(checker.formula[1])
    assert not checker.evaluate(checker.formula[2], assignment)
    return execution, assignment


def main():
    # The unchanged historical helper adjusts sys.path for its original layout.
    # Its exact dependencies are already loaded; retain the caller's path order.
    import_paths = sys.path.copy()
    try:
        delayed = load_source('frozen_delayed', 'frozen/delayed_trace.py')
    finally:
        sys.path[:] = import_paths
    recover = gt.construct(select(TARGETS[0]))
    disclose = delayed.construct(select(delayed.TARGET))
    traces = {'recovery': recover, 'delayed-receipt': disclose}
    (BASE / 'traces').mkdir(exist_ok=True)
    (BASE / 'formulas').mkdir(exist_ok=True)
    for label, execution in traces.items():
        dump(BASE / 'traces' / (label + '.json'), certificate(execution, label))
    counterexample, counter_assignment = initial_counterexample()
    dump(BASE / 'traces/initial-counterexample.json', certificate(counterexample, 'initial-counterexample'))
    dump(BASE / 'traces/initial_epoch_counter_is_zero.witness.json', {
        'source_sha256': gt.SOURCE_SHA, 'target': 'initial_epoch_counter_is_zero',
        'claim': 'counterexample-to-all-traces', 'trace': 'traces/initial-counterexample.json',
        'witness': counter_assignment})
    records = []
    for name in TARGETS:
        label = 'delayed-receipt' if name == delayed.TARGET else 'recovery'
        model = select(name)
        trace_file = BASE / 'traces' / (label + '.json')
        execution = gt.replay(model, json.loads(trace_file.read_text()))
        assignment = infer_assignment(execution)
        formula_file = BASE / 'formulas' / (name + '.txt')
        formula_file.write_text(model.formula_text + '\n')
        witness_file = BASE / 'traces' / (name + '.witness.json')
        dump(witness_file, {'target': name, 'source_sha256': gt.SOURCE_SHA,
                          'trace': str(trace_file.relative_to(BASE)),
                          'witness': assignment})
        records.append({'name': name, 'mode': 'exists-trace',
                        'status': 'exact finite witness checked',
                        'formula_sha256': hashlib.sha256(model.formula_text.encode()).hexdigest(),
                        'trace': str(trace_file.relative_to(BASE)),
                        'witness': str(witness_file.relative_to(BASE)),
                        'protocol_steps': sum(s['kind'] == 'rule' for s in execution.steps),
                        'intruder_sends': sum(s['kind'] == 'intruder-send' for s in execution.steps),
                        'events': len(execution.events),
                        'quantified_variables': len(assignment),
                        'original_formula_checked': True,
                        'all_rules_and_restrictions_checked': True,
                        'tamarin_proof': False})
    origin = 'epoch_generation_secret_derivation_origin'
    replacement = origin + '_with_phase_roots'
    assert THEORY.by_name[origin].formula == THEORY.by_name[replacement].formula
    for name in (origin, replacement, 'initial_epoch_counter_is_zero'):
        (BASE / 'formulas' / (name + '.txt')).write_text(select(name).formula_text + '\n')
    dump(BASE / 'ground_results.json', {
        'source_sha256': gt.SOURCE_SHA,
        'unchanged_operational_model': True, 'unchanged_query_formulas': True,
        'existential_queries': records,
        'historical_origin': {'old': origin, 'already_verified': replacement,
                              'formula_token_equality': True},
        'historical_counter': {'name': 'initial_epoch_counter_is_zero',
                               'status': 'false: exact seven-step ground counterexample',
                               'trace': 'traces/initial-counterexample.json',
                               'witness': 'traces/initial_epoch_counter_is_zero.witness.json'},
        'tamarin_invoked_by_this_checker': False})
    print(json.dumps({'exact_existential_formulas_checked': len(records),
                      'distinct_witness_traces': len(traces),
                      'formula_identity_for_historical_origin': True,
                      'ground_results': str(BASE / 'ground_results.json')}, indent=2))


if __name__ == '__main__':
    main()
