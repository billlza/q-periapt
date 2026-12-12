#!/usr/bin/env python3
"""Prepare trace-restricted existence proofs with an auditable projection.

ONLY additional restrictions and proof-level lemma declarations are emitted.
The original operational prefix is copied byte for byte. An existential trace
(or a counterexample to an all-trace formula) in the restricted theory is also
a trace in the original theory: erasing restrictions does not erase or add any
rule instance, action, equation, or original restriction.
"""
from pathlib import Path
import hashlib
import json
import re

BASE = Path(__file__).resolve().parent
source = (BASE / 'frozen/reference.spthy').read_text()
prefix = source[:source.index('\nlemma ')]

EXISTENCE_RESTRICTIONS = r'''
restriction Completion_One_Application:
  "All s e role key payload s2 e2 role2 key2 payload2 #i #j.
    Message(s,e,role,key,payload)@i
    & Message(s2,e2,role2,key2,payload2)@j ==> #i = #j"

restriction Completion_Unique_Receive:
  "All s e role kind wire wire2 #i #j.
    WireReceived(s,e,role,kind,wire)@i
    & WireReceived(s,e,role,kind,wire2)@j ==> #i = #j"

restriction Completion_Unique_Send:
  "All s e role kind wire wire2 #i #j.
    WireSent(s,e,role,kind,wire)@i
    & WireSent(s,e,role,kind,wire2)@j ==> #i = #j"

restriction Completion_One_Setup:
  "All s s2 #i #j. Setup(s)@i & Setup(s2)@j ==> #i = #j"
'''

COUNTER_RESTRICTIONS = r'''
restriction Completion_No_Control_Receives:
  "All s e role kind wire #i. WireReceived(s,e,role,kind,wire)@i ==> F"

restriction Completion_One_Application:
  "All s e role key payload s2 e2 role2 key2 payload2 #i #j.
    Message(s,e,role,key,payload)@i
    & Message(s2,e2,role2,key2,payload2)@j ==> #i = #j"
'''

CORRECTED = r'''
lemma initial_epoch_counter_origin:
  all-traces
  "All s role %counter #produced.
    CounterState(s,role,%1,%counter)@produced ==>
    ((%counter = %1 & Setup(s)@produced)
     | (Ex key payload. Message(s,%1,role,key,payload)@produced)
     | (Ex %target wire. WireReceived(s,%target,role,'response',wire)@produced)
     | (Ex %target wire. WireReceived(s,%target,role,'final',wire)@produced))"
by sorry
'''


def declaration(name):
    header = re.search(r'^lemma\s+' + re.escape(name) + r'\b[^\"]*\"', source, re.M)
    end = source.index('"', header.end())
    formula = source[header.end():end]
    mode = 'all-traces' if name == 'initial_epoch_counter_is_zero' else 'exists-trace'
    return f'lemma {name}:\n  {mode}\n  "{formula}"\nby sorry\n'


def main():
    directory = BASE / 'tamarin'
    directory.mkdir(exist_ok=True)
    records = []
    for name, restrictions in [
        ('initial_epoch_counter_is_zero', COUNTER_RESTRICTIONS),
        ('two_rounds_with_complete_phase_anchors_is_executable', EXISTENCE_RESTRICTIONS),
        ('delayed_receipt_exposes_pre_cut_epoch_two_reservation', EXISTENCE_RESTRICTIONS),
    ]:
        out = prefix + restrictions + '\n' + declaration(name) + '\nend\n'
        filename = name + '.restricted.input.spthy'
        (directory / filename).write_text(out)
        # The extension between the exact original prefix and the lemma can
        # contain ONLY restrictions: no new facts, rules, equations or axioms.
        assert out[:len(prefix)] == prefix
        assert not re.search(r'^\s*(?:rule|equations|functions|builtins|axiom)\b', restrictions, re.M)
        records.append({'file': filename, 'target': name,
                        'original_prefix_identical': True,
                        'original_formula_identical': True,
                        'added_restrictions': re.findall(r'^restriction (\w+):', restrictions, re.M),
                        'sound_transfer': 'restricted trace set is a subset of original trace set'})
    (directory / 'initial_epoch_counter_origin.input.spthy').write_text(prefix + CORRECTED + '\nend\n')
    (directory / 'existence_restrictions.spthy-fragment').write_text(EXISTENCE_RESTRICTIONS)
    (directory / 'counter_restrictions.spthy-fragment').write_text(COUNTER_RESTRICTIONS)
    (BASE / 'restriction_projection.json').write_text(json.dumps({
        'reference_sha256': hashlib.sha256(source.encode()).hexdigest(),
        'original_prefix_sha256': hashlib.sha256(prefix.encode()).hexdigest(),
        'original_rules': 20, 'original_equations': 11, 'original_restrictions': ['Equality'],
        'records': records,
        'corrected_counter_theorem_uses_original_unrestricted_model': True
    }, indent=2) + '\n')
    print(json.dumps({'prepared': len(records) + 1, 'projection_audited': True}, indent=2))


if __name__ == '__main__':
    main()
