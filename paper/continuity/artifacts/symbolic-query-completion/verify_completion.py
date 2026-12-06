#!/usr/bin/env python3
"""Recheck all thirteen logical dispositions and read back formal receipts.

Default execution re-runs both finite semantic implementations, exact-formula
checking, controls and structural/logical audits. It verifies retained Tamarin
receipt/file identities; actual no-search Tamarin replay is available through
run_tamarin.py and is not silently claimed by this offline checker.
"""
from pathlib import Path
import hashlib
import json
import re
import subprocess

BASE = Path(__file__).resolve().parent


def invoke(*args):
    result = subprocess.run(
        ['sh', str(BASE.parents[3] / 'artifact/python-run.sh'), str(BASE / args[0]), *args[1:]],
        cwd=BASE, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(' '.join(args) + '\n' + result.stderr)
    return result.stdout


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_identity():
    """Validate fixed inputs before executing them; never rebaseline evidence."""
    identity_path = BASE / 'source_identity.json'
    identity = json.loads(identity_path.read_text())
    expected = identity['frozen_support']
    actual = {path.name: sha(path) for path in (BASE / 'frozen').iterdir() if path.is_file()}
    if set(actual) != set(expected):
        raise ValueError('Frozen support-file inventory differs from source_identity.json')
    for name, digest in expected.items():
        if actual[name] != digest:
            raise ValueError('Frozen support-file digest differs: ' + name)
    if actual['reference.spthy'] != identity['member_sha256']:
        raise ValueError('Frozen reference differs from the recorded archive member')
    return {'manifest_sha256': sha(identity_path), 'frozen_files': len(actual),
            'reference_sha256': actual['reference.spthy']}


def formal_receipt(name, target, expected):
    receipt_path = BASE / 'tamarin' / (name + '.receipt.json')
    receipt = json.loads(receipt_path.read_text())
    assert receipt['complete_terminal_summary'] and receipt['returncode'] == 0
    assert receipt['resource_stop'] is None
    assert receipt['input_unchanged'] and sha(BASE / receipt['input']) == receipt['input_sha256']
    assert sha(BASE / receipt['output']) == receipt['output_sha256']
    stdout = BASE / 'tamarin' / (name + '.stdout')
    stderr = BASE / 'tamarin' / (name + '.stderr')
    assert sha(stdout) == receipt['stdout_sha256'] and sha(stderr) == receipt['stderr_sha256']
    assert receipt['results'][target]['status'] == expected
    assert receipt['results'][target]['mode'] == 'all-traces'
    text = stdout.read_text()
    assert re.search(r'^\s*' + re.escape(target) + r' \(all-traces\): '
                     + re.escape(expected) + r' \(\d+ steps\)', text, re.M)
    return {'receipt': str(receipt_path.relative_to(BASE)), 'proof': receipt['output'],
            'status': expected, 'steps': receipt['results'][target]['steps'],
            'no_search_replay': not receipt['search']}


def main():
    source_identity = frozen_identity()
    invoke('complete_ground_queries.py')
    ground = json.loads((BASE / 'ground_results.json').read_text())
    independent = []
    for query in ground['existential_queries']:
        report = json.loads(invoke('independent_check.py', str(BASE / query['trace']),
                                   str(BASE / query['witness'])))
        assert report['formula_sha256'] == query['formula_sha256']
        assert report['complete_formula_true'] and not report['counterexample_to_all_traces']
        independent.append(report)
    (BASE / 'independent_results.json').write_text(json.dumps({
        'queries': independent, 'all_passed': True, 'count': len(independent)}, indent=2) + '\n')
    counter = ground['historical_counter']
    counter_report = json.loads(invoke('independent_check.py', str(BASE / counter['trace']),
                                       str(BASE / counter['witness'])))
    assert not counter_report['complete_formula_true'] and counter_report['counterexample_to_all_traces']
    (BASE / 'initial_counterexample_independent.json').write_text(json.dumps(counter_report, indent=2) + '\n')
    invoke('check_controls.py')
    invoke('check_counter_induction.py')
    invoke('check_logical_transfers.py')
    original = json.loads((BASE / 'frozen/reference_result.json').read_text())
    assert original['final_certificate_sha256'] == ground['source_sha256']
    old_results = original['final_results']
    incomplete = {n for n, result in old_results.items() if result['status'] == 'analysis incomplete'}
    assert len(incomplete) == 13
    origin = ground['historical_origin']
    assert old_results[origin['already_verified']]['status'] == 'verified'
    assert old_results[origin['already_verified']]['steps'] == 591
    direct_counter = formal_receipt('counter-unrestricted-replay', 'initial_epoch_counter_is_zero', 'falsified - found trace')
    corrected_counter = formal_receipt('initial-counter-origin-replay', 'initial_epoch_counter_origin', 'verified')
    fresh_replays = [
        formal_receipt('counter-verification-20261202', 'initial_epoch_counter_is_zero', 'falsified - found trace'),
        formal_receipt('origin-verification-20261202', 'initial_epoch_counter_origin', 'verified'),
    ]
    dispositions = []
    for query in ground['existential_queries']:
        dispositions.append({'name': query['name'], 'original_search_status': 'analysis incomplete',
                             'logical_status': 'true', 'disposition': 'complete exact existential witness',
                             'evidence': {'trace': query['trace'], 'witness': query['witness'],
                                          'independent_complete_formula_check': True},
                             'direct_original_tamarin_certificate': False})
    dispositions.append({'name': origin['old'], 'original_search_status': 'analysis incomplete',
                         'logical_status': 'true', 'disposition': 'same proposition as an already verified theorem',
                         'evidence': {'proved_alias': origin['already_verified'],
                                      'exact_formula_token_identity': True, 'verified_steps': 591,
                                      'certificate': 'frozen/reference.spthy'},
                         'new_tamarin_search_claimed': False})
    dispositions.append({'name': counter['name'], 'original_search_status': 'analysis incomplete',
                         'logical_status': 'false', 'disposition': 'retained and explicitly refuted obsolete invariant',
                         'evidence': {'ground_trace': counter['trace'], 'independent_full_formula_falsification': True,
                                      'tamarin': direct_counter},
                         'replacement': 'counter = 1 + per-session/role/epoch application-message count'})
    assert {x['name'] for x in dispositions} == incomplete
    result = {
        'reference_sha256': ground['source_sha256'],
        'original_inventory': {'total': 40, 'verified': 27, 'analysis_incomplete': 13, 'unchanged': True},
        'completion': {'originally_incomplete': 13, 'logically_resolved': 13,
                       'complete_existential_witnesses': 11, 'verified_formula_identity': 1,
                       'refuted_historical_invariants': 1, 'unresolved_logical_propositions': 0},
        'dispositions': dispositions,
        'replacement_counter_invariant': {'unbounded_induction': 'counter_induction.json',
                                          'supporting_first_order_tamarin_property': corrected_counter},
        'evidence_types': {'finite_witness_certificates_are_not_tamarin_certificates': True,
                           'existential_truth_does_not_require_unbounded_search_exhaustion': True,
                           'skeleton_expands_by_fresh_and_public_deduction_rules_preserving_query_events': True,
                           'original_unbounded_secrecy_certificate_is_unchanged': True},
        'tamarin_invoked_by_this_verifier': False,
        'additional_no_search_replays': fresh_replays,
        'frozen_input_identity': source_identity,
    }
    (BASE / 'completion_manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    assert sha(BASE / 'source_identity.json') == source_identity['manifest_sha256']
    print(json.dumps(result['completion'], indent=2))


if __name__ == '__main__':
    main()
