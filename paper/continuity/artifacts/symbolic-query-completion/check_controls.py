#!/usr/bin/env python3
"""Adversarial checks of the independent finite-certificate validator."""
from pathlib import Path
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    '_q_periapt_symbolic_control_source', BASE / 'complete_ground_queries.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load complete symbolic witness source')
complete = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = complete
SPEC.loader.exec_module(complete)
gt = complete.gt
TARGET = 'two_rounds_with_complete_phase_anchors_is_executable'


def main():
    original = json.loads((BASE / 'traces/recovery.json').read_text())
    witness = json.loads((BASE / 'traces' / (TARGET + '.witness.json')).read_text())
    cases = []

    def add(name, trace, assignment=None, expected=False):
        cases.append((name, trace, assignment or witness, expected))

    add('unchanged', copy.deepcopy(original), expected=True)
    renamed = copy.deepcopy(original)
    for node in renamed['nodes']:
        if node[0] == 'fresh':
            node[1] = 'alpha-' + node[1]
    add('alpha-renamed-fresh-atoms', renamed, expected=True)

    model = complete.select(TARGET)
    for name, rule, hints in [
        ('extra-valid-snapshot', 'Snapshot', {'role': 'B', 'phase': '0'}),
        ('valid-identity-leak', 'Reveal_Identity', {'role': 'A'}),
        ('valid-entropy-leak', 'Reveal_Entropy', {'kind': 'generation'}),
    ]:
        execution = gt.replay(model, copy.deepcopy(original))
        sid = execution.unique_event('SessionKeys', [])[1].args[0]
        arguments = {'s': sid, **{k: execution.arena.public(v) for k, v in hints.items()}}
        if rule == 'Reveal_Entropy':
            arguments['%epoch'] = execution.arena.natural(3)
        elif rule == 'Snapshot':
            arguments['%epoch'] = execution.arena.natural(2)
        execution.fire(rule, arguments)
        add(name, json.loads(json.dumps(complete.certificate(execution, name))))

    bad = copy.deepcopy(original)
    bad['steps'].pop(6)
    add('missing-linear-phase-transition', bad)
    bad = copy.deepcopy(original)
    fresh_steps = [step for step in bad['steps'] if step.get('rule') == 'Identity_Key']
    fresh_steps[1]['substitution']['~signer'] = fresh_steps[0]['substitution']['~signer']
    add('reused-fresh-signer', bad)
    bad = copy.deepcopy(original)
    first_input = next(step for step in bad['steps'] if step['kind'] == 'intruder-send')
    first_input['recipe'] = {'out': len(bad['outputs']) - 1}
    add('future-network-output', bad)
    bad = copy.deepcopy(original)
    first_input = next(step for step in bad['steps'] if step['kind'] == 'intruder-send')
    first_input['recipe'] = {'fresh': 'unavailable-secret'}
    add('private-literal-attacker-recipe', bad)
    bad = copy.deepcopy(original)
    bad['nodes'][next(i for i, node in enumerate(bad['nodes']) if node[0] == 'nat')][1] = 0
    add('zero-natural', bad)

    bad_witness = copy.deepcopy(witness)
    bad_witness['witness']['#g2'] = bad_witness['witness']['#c']
    add('wrong-reservation-time', copy.deepcopy(original), bad_witness)
    bad_witness = copy.deepcopy(witness)
    bad_witness['witness']['phase_b_marker'] = bad_witness['witness']['phase_a_marker']
    add('wrong-phase-owner', copy.deepcopy(original), bad_witness)
    bad_witness = copy.deepcopy(witness)
    del bad_witness['witness']['#ca2']
    add('omitted-existential-variable', copy.deepcopy(original), bad_witness)

    results = []
    with tempfile.TemporaryDirectory(prefix='symbolic-controls-') as temp:
        temp = Path(temp)
        for name, trace, assignment, expected in cases:
            trace_path, witness_path = temp / (name + '.trace.json'), temp / (name + '.witness.json')
            trace_path.write_text(json.dumps(trace))
            witness_path.write_text(json.dumps(assignment))
            process = subprocess.run(['sh', str(BASE.parents[3] / 'artifact/python-run.sh'),
                                      str(BASE / 'independent_check.py'),
                                      str(trace_path), str(witness_path)], text=True, capture_output=True)
            passed = process.returncode == 0
            assert passed == expected, (name, expected, process.returncode, process.stderr)
            results.append({'name': name, 'expected_accept': expected,
                            'accepted': passed, 'control_passed': True,
                            'failure': process.stderr.strip().splitlines()[-1] if not passed else None})
    (BASE / 'control_results.json').write_text(json.dumps({'all_passed': True, 'controls': results}, indent=2) + '\n')
    print(json.dumps({'controls_passed': len(results), 'positive_controls': sum(x[3] for x in cases),
                      'negative_controls': sum(not x[3] for x in cases)}, indent=2))


if __name__ == '__main__':
    main()
