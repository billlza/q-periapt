"""Finite delayed-receipt disclosure witness in the unchanged pinned model."""
from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = Path(__file__).resolve().parent
HELPERS = ROOT / 'target/continuity-ground-witness'
sys.path.insert(0, str(ROOT / 'artifact'))
sys.path.insert(0, str(HELPERS))
import ground_trace as gt
import continuity_multi_epoch_search as contract

TARGET = 'delayed_receipt_exposes_pre_cut_epoch_two_reservation'
SOURCE = ROOT / 'target/continuity-two-round-diagnostic/run-01/original.spthy'
HELPER_SHA = '60f0bfeaaadc5c6582d56a5ad0e6df60349827d8e76e081fa32e3763807543ef'

def model():
    gt.require(hashlib.sha256((HELPERS / 'ground_trace.py').read_bytes()).hexdigest() == HELPER_SHA,
               'Frozen ground semantics helper changed')
    data = SOURCE.read_bytes()
    selected = gt.Model(data)
    # Select another existing query verbatim. No equation, rule, restriction,
    # attribute, quantifier or original source byte is changed.
    queries = contract.theory(data)
    selected.query = queries.by_name[TARGET]
    gt.require(selected.query.mode == 'exists-trace', 'Selected query mode changed')
    clean = contract.uncomment(data.decode())
    header = next(h for h in contract._HEADER.finditer(clean) if h[1] == TARGET)
    selected.formula_text = clean[header.end():clean.index('"', header.end())]
    gt.require(tuple(contract._TOKEN.findall(selected.formula_text)) == selected.query.formula,
               'Selected exact formula differs')
    return selected

def construct(selected):
    e = gt.Execution(selected)
    a = e.arena
    sa = e.fire('Identity_Key')['~signer']; sb = e.fire('Identity_Key')['~signer']
    wa = e.fire('Storage_Key')['~wrapping']; wb = e.fire('Storage_Key')['~wrapping']
    e.deliver({'public': 'delayed-receipt-context'})
    sid = e.fire('Setup', {'sa': sa, 'sb': sb, 'wa': wa, 'wb': wb})['~sid']
    A, B = a.public('A'), a.public('B')

    def phase(names, role_name, role):
        for name in names: e.fire(name, {'s': sid, role_name: role})

    phase(['Key_Reservation_1', 'Offer_Signing_2', 'Offer_Commit_3'], 'p', A)
    e.deliver(e.last_output())
    phase(['Response_Reservation_4', 'Response_Compute_5', 'Response_Commit_6'], 'r', B)
    e.deliver(e.last_output())
    phase(['Final_Reservation_7', 'Final_Commit_8'], 'p', A)
    e.deliver(e.last_output())
    phase(['Receipt_Reservation_9', 'Receipt_Commit_0'], 'r', B)
    delayed_receipt = e.last_output()
    # B is Ready at epoch 2; A has not received that receipt. B can prepare
    # its next offer before the Cut while A's confirmation remains delayed.
    phase(['Key_Reservation_1', 'Offer_Signing_2', 'Offer_Commit_3'], 'p', B)
    next_offer = e.last_output()
    e.fire('Snapshot', {'s': sid, 'role': B, '%epoch': a.natural(3), 'phase': a.public('3')})
    snapshot = e.last_output()
    e.fire('Cut', {'s': sid})
    cut = e.last_output()
    e.deliver(delayed_receipt)
    e.fire('Receipt_Accept_0', {'s': sid, 'p': A})
    e.deliver(next_offer)
    phase(['Response_Reservation_4', 'Response_Compute_5', 'Response_Commit_6'], 'r', A)
    next_response = e.last_output()
    e.deliver(next_response)
    phase(['Final_Reservation_7', 'Final_Commit_8'], 'p', B)
    e.deliver(e.last_output())
    phase(['Receipt_Reservation_9', 'Receipt_Commit_0'], 'r', A)
    e.deliver(e.last_output())
    e.fire('Receipt_Accept_0', {'s': sid, 'p': B})
    e.fire('Application_Message', {'s': sid, 'role': A, '%epoch': a.natural(3)})
    application = e.last_output()

    # Knowledge contains only public output recipes, explicit pair projections,
    # and the legal snapshot decryption / KEM decapsulation below. Function
    # arguments are never treated as observable merely from their constructor.
    known = {}
    def admit(recipe):
        value = e.recipe(recipe)
        if value in known: return value
        known[value] = recipe
        kind, name, args = a.nodes[value]
        if kind == 'fun' and name == 'pair':
            admit(gt.call('fst', recipe)); admit(gt.call('snd', recipe))
        return value

    for index in range(len(e.outputs)): admit({'out': index})
    plaintext = gt.call('sdec', snapshot, gt.call('snd', cut))
    admit(plaintext)
    _, generation = e.unique_event('GenerationSecret', [sid, a.natural(3)])
    secret = generation.args[2]
    gt.require(secret in known, 'Generation secret was not derived from the captured public record')
    ciphertexts = [term for term in known if a.nodes[term][:2] == ('fun', 'kemct')]
    for ciphertext in ciphertexts: admit(gt.call('decap', known[secret], known[ciphertext]))

    def recipe_for(term, path=()):
        if term in known: return known[term]
        kind, name, args = a.nodes[term]
        if kind == 'public': result = {'public': name}
        elif kind == 'nat': result = {'nat': name}
        elif kind == 'fun': result = gt.call(name, *(recipe_for(arg, (*path, (name, index))) for index, arg in enumerate(args)))
        else: raise gt.TraceError(f'No attacker recipe for private fresh atom {name}; constructor path {path}')
        gt.require(e.recipe(result) == term, 'Reconstructed public recipe differs')
        known[term] = result
        return result

    _, message = e.unique_event('Message', [sid, a.natural(3), A])
    key_recipe = recipe_for(message.args[3])
    ciphertext_recipe = application
    for _ in range(4): ciphertext_recipe = gt.call('snd', ciphertext_recipe)
    payload_recipe = gt.call('sdec', ciphertext_recipe, key_recipe)
    gt.require(e.deliver(payload_recipe) == message.args[4], 'Derived value is not the actual application plaintext')
    return e

def assignment(e):
    a = e.arena
    setup_time, setup = e.unique_event('SessionKeys', [])
    sid, sa, sb = setup.args
    A, B, n2, n3 = a.public('A'), a.public('B'), a.natural(2), a.natural(3)
    b1_time, b1 = e.unique_event('Confirmed', [sid, B, n2])
    a1_time, _ = e.unique_event('Confirmed', [sid, A, n2])
    a2_time, a2 = e.unique_event('Confirmed', [sid, A, n3])
    b2_time, _ = e.unique_event('Confirmed', [sid, B, n3])
    snap_time, snap = e.unique_event('Snapshot', [sid])
    cut_time, _ = e.unique_event('Cut', [sid])
    generation_time, _ = e.unique_event('KeyReserved', [sid, n3, B])
    encapsulation_time, _ = e.unique_event('EncapReserved', [sid, n3, A])
    message_time, message = e.unique_event('Message', [sid, n3, A])
    known_time, _ = e.unique_event('K', [message.args[4]])
    terms = {'s': sid, 'sa': sa, 'sb': sb, 'root1': b1.args[3], 'parent1': b1.args[4],
             'root2': a2.args[3], 'parent2': a2.args[4], 'revision': snap.args[3],
             'key': message.args[3], 'payload': message.args[4]}
    times = {'#setup': setup_time, '#b1': b1_time, '#g2': generation_time, '#snap': snap_time,
             '#c': cut_time, '#a1': a1_time, '#e2': encapsulation_time,
             '#a2': a2_time, '#b2': b2_time, '#m': message_time, '#known': known_time}
    return {**{n: ('term', v) for n, v in terms.items()}, **{n: ('time', v) for n, v in times.items()}}

def certificate(e):
    return {'source_sha256': gt.SOURCE_SHA, 'target': TARGET,
            'scope': 'Finite source-derived execution skeleton; not a Tamarin certificate.',
            'nodes': e.arena.nodes, 'steps': e.steps, 'outputs': e.outputs,
            'events': [[t, f.name, list(f.args)] for t, f in e.events]}

if __name__ == '__main__':
    selected = model()
    execution = construct(selected)
    witness = assignment(execution)
    gt.FormulaCheck(execution).check(witness)
    trace = certificate(execution)
    # Use the exact JSON-serialized representation for no-search replay.
    replayed = gt.replay(selected, json.loads(json.dumps(trace)))
    gt.FormulaCheck(replayed).check(assignment(replayed))
    result = {'target': TARGET, 'source_sha256': gt.SOURCE_SHA, 'helper_sha256': HELPER_SHA,
              'exact_formula_sha256': hashlib.sha256(selected.formula_text.encode()).hexdigest(),
              'witness': witness, 'steps': len(execution.steps),
              'protocol_steps': sum(s['kind'] == 'rule' for s in execution.steps),
              'intruder_sends': sum(s['kind'] == 'intruder-send' for s in execution.steps),
              'fresh_atoms': len(execution.fresh), 'events': len(execution.events), 'outputs': len(execution.outputs),
              'dag_nodes': len(execution.arena.nodes), 'exact_formula_checked': True,
              'same_checker_replay_completed': True, 'independent_replay_completed': False,
              'tamarin_invoked': False, 'original_model_and_query_inventory_changed': False}
    for name, body in [('TRACE.json', trace), ('READBACK.json', result)]:
        with (BASE / name).open('x') as stream: json.dump(body, stream, indent=2); stream.write('\n')
    print(json.dumps(result, indent=2), flush=True)
