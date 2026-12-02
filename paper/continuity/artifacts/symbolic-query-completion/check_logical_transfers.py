#!/usr/bin/env python3
"""Check exact formula identity, conjunct projection and trace restriction maps."""
from pathlib import Path
import hashlib
import importlib.util
import json
import re
import sys

BASE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    '_q_periapt_symbolic_transfer_source', BASE / 'complete_ground_queries.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load complete symbolic witness source')
complete = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = complete
SPEC.loader.exec_module(complete)
STRONG = 'two_rounds_with_complete_phase_anchors_is_executable'


def parsed(name):
    model = complete.select(name)
    parser = complete.gt.FormulaParser(model.formula_text, model.functions)
    result = parser.formula()
    assert parser.peek() is None
    return result


class CompleteFormula(complete.gt.FormulaParser):
    def formula(self):
        value = self.conjunction()
        while self.peek() == '∨':
            self.take()
            value = ('or', value, self.conjunction())
        if self.peek() == '⇒':
            self.take()
            value = ('implies', value, self.formula())
        return value


def normalized_formula(text, functions):
    text = re.sub(r'\bAll\b', '∀', text)
    text = re.sub(r'\bEx\b', '∃', text)
    text = text.replace('==>', '⇒').replace('&', '∧').replace('|', '∨')
    text = re.sub(r'@\s*(?!#)([A-Za-z_]\w*)', r'@ #\1', text)
    parser = CompleteFormula(text, functions)
    result = parser.formula()
    assert parser.peek() is None
    return result


def main():
    strongest = parsed(STRONG)
    atoms = set(complete.conjuncts(strongest[2]))
    variables = set(strongest[1])
    projections = []
    for name in complete.TARGETS:
        if name.startswith('delayed_receipt_'):
            continue
        formula = parsed(name)
        target_atoms = set(complete.conjuncts(formula[2]))
        assert set(formula[1]) <= variables
        assert target_atoms <= atoms, name
        projections.append({'target': name, 'existential_variable_projection': list(formula[1]),
                            'every_target_conjunct_is_an_exact_source_conjunct': True,
                            'source_conjuncts': len(atoms), 'target_conjuncts': len(target_atoms)})
    old = 'epoch_generation_secret_derivation_origin'
    new = old + '_with_phase_roots'
    assert complete.THEORY.by_name[old].formula == complete.THEORY.by_name[new].formula
    original = json.loads((BASE / 'frozen/reference_result.json').read_text())
    reusable = [query for query in complete.THEORY.queries if query.reusable]
    assert len(reusable) == 24
    assert all(original['final_results'][query.name]['status'] == 'verified' for query in reusable)
    assert not complete.THEORY.by_name['initial_epoch_counter_is_zero'].reusable
    assert not complete.THEORY.by_name[old].reusable
    main_name = 'multi_epoch_fresh_reservations_recover_symbolic_message_secrecy'
    assert original['final_results'][main_name]['status'] == 'verified'
    assert original['final_results'][main_name]['steps'] == 508
    extensions = []
    for label in ('recovery', 'delayed-receipt'):
        trace = json.loads((BASE / 'traces' / (label + '.json')).read_text())
        events = trace['events']
        assert len([1 for t, n, a in events if n == 'Message']) == 1
        assert len([1 for t, n, a in events if n == 'Setup']) == 1
        for predicate in ('WireSent', 'WireReceived'):
            times = {}
            for t, n, args in events:
                if n != predicate:
                    continue
                key = tuple(args[:4])
                assert key not in times or times[key] == t
                times[key] = t
        extensions.append({'trace': label, 'all_four_existence_restrictions_hold': True})
    counter = json.loads((BASE / 'traces/initial-counterexample.json').read_text())
    assert not any(n == 'WireReceived' for t, n, a in counter['events'])
    assert len([1 for t, n, a in counter['events'] if n == 'Message']) == 1
    extensions.append({'trace': 'initial-counterexample', 'both_counter_restrictions_hold': True})
    source = complete.SOURCE.decode()
    prefix = source[:source.index('\nlemma ')]
    projection = json.loads((BASE / 'restriction_projection.json').read_text())
    for record in projection['records']:
        data = (BASE / 'tamarin' / record['file']).read_text()
        assert data.startswith(prefix)
        extension = data[len(prefix):data.index('\nlemma ', len(prefix))]
        assert re.findall(r'^restriction (\w+):', extension, re.M) == record['added_restrictions']
        # Extract complete quoted formulas, then require that the remainder is
        # only the declared restriction headers and whitespace.
        residue = re.sub(r'"[^\"]*"', '', extension, flags=re.S)
        residue = re.sub(r'\brestriction\s+\w+\s*:', '', residue)
        assert not residue.strip(), 'An unaccounted operational declaration was added'
        selected = complete.contract.theory(data.encode()).by_name[record['target']]
        assert selected.formula == complete.THEORY.by_name[record['target']].formula
    counter_files = ['initial_epoch_counter_origin.input.spthy',
                     'initial_epoch_counter_origin.proof.spthy',
                     'initial-counter-origin-replay.proof.spthy',
                     'origin-verification-20261202.proof.spthy']
    counter_contract = None
    counter_formula = None
    for name in counter_files:
        data = (BASE / 'tamarin' / name).read_bytes()
        theory = complete.contract.theory(data)
        assert theory.prefix == complete.THEORY.prefix, name
        clean = complete.contract.uncomment(data.decode())
        h = next(complete.contract._HEADER.finditer(clean))
        formula_text = clean[h.end():clean.index('"', h.end())]
        formula = normalized_formula(formula_text, complete.select(STRONG).functions)
        if counter_contract is None:
            counter_contract = theory
            counter_formula = formula
        else:
            assert theory.queries[0].name == counter_contract.queries[0].name
            assert theory.queries[0].attributes == counter_contract.queries[0].attributes
            assert formula == counter_formula, 'Corrected counter proof changed the proposition'
    for name in ['counter-unrestricted-replay.input.spthy', 'counter-unrestricted-replay.proof.spthy',
                 'counter-verification-20261202.proof.spthy']:
        theory = complete.contract.theory((BASE / 'tamarin' / name).read_bytes())
        assert theory.prefix == complete.THEORY.prefix, name
        query = theory.by_name['initial_epoch_counter_is_zero']
        assert query.mode == 'all-traces'
        assert query.formula == complete.THEORY.by_name[query.name].formula
    result = {
        'reference_sha256': complete.gt.SOURCE_SHA,
        'historical_origin_formula_identity': {'old': old, 'verified': new, 'exact_token_identity': True},
        'all_reusable_premises_verified': True,
        'reusable_premise_count': len(reusable),
        'obsolete_counter_is_not_a_reusable_premise': True,
        'main_secrecy_certificate_unchanged': {'name': main_name, 'verified_steps': 508},
        'strongest_exists_query': STRONG, 'existential_projections': projections,
        'witness_restriction_checks': extensions,
        'only_trace_restrictions_added_to_restricted_inputs': True,
        'original_rules_equations_actions_and_equality_restriction_retained': True,
        'corrected_counter_tamarin_input_proof_replay_contract_identical': True,
        'counterexample_tamarin_replay_has_original_unrestricted_model_and_exact_old_formula': True,
        'projection_theorem': 'Traces(T plus R) is a subset of Traces(T); existence and counterexamples transfer unchanged',
        'warning': 'This projection does not transfer a universal positive result from a restricted theory.'
    }
    (BASE / 'logical_transfer_results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'exact_formula_identity': True, 'existential_projections': len(projections),
                      'restriction_projection_audited': True,
                      'corrected_counter_contract_identical': True}, indent=2))


if __name__ == '__main__':
    main()
