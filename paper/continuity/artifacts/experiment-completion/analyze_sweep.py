#!/usr/bin/env python3
"""Recount native traces and independently reconstruct their public network schedule."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import statistics
import tempfile

ROOT = Path(__file__).resolve().parent
PLAN = json.loads((ROOT / 'plan.json').read_text())
spec = importlib.util.spec_from_file_location('retained_trace_auditor', ROOT.parent / 'matched-comparison/audit_matched_traces.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
# The retained auditor's native rules are parameterized only by this declared
# opportunity cardinality. Its original 2,048-opportunity corpus is unchanged.
audit.N = PLAN['opportunities_per_execution']
MASK = (1 << 64) - 1

def case_id(budget, age, loss, window, seed):
    return f'b{budget}-a{age}-l{loss}-w{window}-s{seed}'

def cases():
    return list(itertools.product(PLAN['budgets'], PLAN['minimum_retry_sender_turns'],
        PLAN['loss_percent'], PLAN['reverse_flush_window'], PLAN['schedule_seeds']))

def schedule_value(seed, opportunity):
    value = (seed + (opportunity + 1) * 0x9e3779b97f4a7c15) & MASK
    value = ((value ^ (value >> 30)) * 0xbf58476d1ce4e5b9) & MASK
    value = ((value ^ (value >> 27)) * 0x94d049bb133111eb) & MASK
    return value ^ (value >> 31)

def analyze_trace(path, parameters):
    budget, age, loss, window, seed = parameters
    compact, detail = audit.native(path, f'continuity-{budget}', 'parameter_sweep')
    trace = audit.rows(path)
    interventions = [x for x in trace if x['event'] == 'intervention']
    expected = {'event':'intervention', 'retry_min_sender_turns':age, 'loss_percent':loss,
                'reverse_flush_window':window, 'schedule_seed':seed}
    audit.require(interventions == [expected], 'intervention differs from frozen plan')
    emissions = {x['opportunity']:x for x in trace if x['event'] == 'emit'}
    choices = [x for x in trace if x['event'] == 'transport_choice']
    audit.require(len(choices) == audit.N, 'incomplete transport choices')
    expected_receives, queue = [], []
    for i, row in enumerate(choices):
        value = schedule_value(seed, i)
        dropped = value % 100 < loss
        audit.require(row == {'event':'transport_choice','opportunity':i,'value':value,'dropped':dropped},
                      'transport mask differs from public opportunity-indexed generator')
        if not dropped and i in emissions:
            queue.append(i)
        if (i + 1) % window == 0:
            expected_receives.extend((i, source) for source in reversed(queue))
            queue = []
    expected_receives.extend((audit.N, source) for source in queue)
    receives = [x for x in trace if x['event'] == 'receive']
    audit.require([(x['opportunity'],x['source_opportunity']) for x in receives] == expected_receives,
                  'delivery schedule differs from loss/reorder construction')
    last_data = {}
    observed_ages = []
    for row in trace:
        if row['event'] != 'emit' or row['kind'] not in ('application','retry'):
            continue
        identity = (row['owner'],row['logical'])
        turn = row['opportunity'] // 2 + 1
        if row['kind'] == 'retry':
            audit.require(identity in last_data, 'retry without prior application emission')
            delta = turn - last_data[identity]
            audit.require(delta >= age, 'retry before minimum sender age')
            observed_ages.append(delta)
        else:
            audit.require(identity not in last_data, 'duplicate first application emission')
        last_data[identity] = turn
    checkpoints = [x for x in trace if x['event'] == 'checkpoint']
    audit.require([x['opportunity'] for x in checkpoints] == list(range(audit.N)) + [audit.N],
                  'checkpoint sequence incomplete')
    for previous, current in zip(checkpoints, checkpoints[1:]):
        for field in ('revisions','sync_data','confirmed_epochs','sending_epochs'):
            audit.require(all(b >= a for a,b in zip(previous[field],current[field])),
                          'nonmonotone native checkpoint: '+field)
    commits = {x['request']:x for x in trace if x['event'] == 'commit'}
    recovered = [x['opportunity'] for x in commits.values() if x['epoch'] > 0]
    recovered_deliveries = [x['opportunity'] for x in receives if x['outcome'] == 'delivered'
        and commits[int(x['logical'].rsplit('-',1)[1])]['epoch'] > 0]
    blocked = Counter(x['reason'] for x in trace if x['event'] == 'admission_blocked')
    control_outcomes = Counter(x['outcome'] for x in receives if x['kind'] == 'control')
    application_outcomes = Counter(x['outcome'] for x in receives if x['kind'] in ('application','retry'))
    metric = {k:compact[k] for k in ('opportunities','offered','committed','delivered','uncommitted',
        'post_capture_committed','derived_owner_A','derived_owner_B','emitted_bytes','application_frames',
        'ack_frames','control_frames','retry_application_frames','durable_image_revision_increments','physical_sync_data')}
    metric.update({'case':case_id(*parameters),'budget':budget,'retry_age':age,'loss_percent':loss,
        'reorder_window':window,'schedule_seed':seed,'status':'passed',
        'committed_not_delivered':compact['committed']-compact['delivered'],
        'bytes_per_delivery':compact['emitted_bytes']/compact['delivered'] if compact['delivered'] else None,
        'confirmed_epochs':checkpoints[-1]['confirmed_epochs'],
        'sending_epochs':checkpoints[-1]['sending_epochs'],
        'first_post_capture_new_epoch_commit_opportunity':min(recovered) if recovered else None,
        'first_post_capture_new_epoch_delivery_opportunity':min(recovered_deliveries) if recovered_deliveries else None,
        'admission_blocked':dict(blocked),'control_receive_outcomes':dict(control_outcomes),
        'application_receive_outcomes':dict(application_outcomes),
        'observed_minimum_retry_age':min(observed_ages) if observed_ages else None,
        'retry_emissions_after_prior_logical_delivery':detail['retry_emissions_after_prior_logical_delivery'],
        'trace_sha256':detail['trace_sha256']})
    return metric

def derive(base):
    rows = []
    for parameters in cases():
        name = case_id(*parameters)
        directory = base / name
        receipt = json.loads((directory/'receipt.json').read_text())
        audit.require(receipt['exit_code'] == 0 and receipt['case'] == name, 'execution failed or misidentified: '+name)
        data = gzip.decompress((directory/'trace.jsonl.gz').read_bytes())
        audit.require(hashlib.sha256(data).hexdigest() == receipt['trace_sha256'], 'trace/receipt mismatch: '+name)
        with tempfile.NamedTemporaryFile(suffix='.jsonl') as stream:
            stream.write(data);stream.flush()
            row = analyze_trace(Path(stream.name), parameters)
        rows.append(row)
    audit.require(len(rows) == PLAN['total_executions'], 'case count')
    keyed = {(r['budget'],r['retry_age'],r['loss_percent'],r['reorder_window'],r['schedule_seed']):r for r in rows}
    comparisons = []
    for budget,loss,window,seed in itertools.product(PLAN['budgets'],PLAN['loss_percent'],PLAN['reverse_flush_window'],PLAN['schedule_seeds']):
        baseline = keyed[budget,0,loss,window,seed]
        for age in PLAN['minimum_retry_sender_turns'][1:]:
            row = keyed[budget,age,loss,window,seed]
            comparisons.append({'baseline':baseline['case'],'intervention':row['case'],'budget':budget,'retry_age':age,
                'loss_percent':loss,'reorder_window':window,'schedule_seed':seed,
                'baseline_delivered':baseline['delivered'],'intervention_delivered':row['delivered'],
                'delivered_difference':row['delivered']-baseline['delivered'],
                'delivered_relative_change':row['delivered']/baseline['delivered']-1 if baseline['delivered'] else None,
                'bytes_per_delivery_relative_change':row['bytes_per_delivery']/baseline['bytes_per_delivery']-1
                    if baseline['bytes_per_delivery'] and row['bytes_per_delivery'] else None,
                'derived_difference':row['derived_owner_A']-baseline['derived_owner_A']})
    by_age = []
    for budget,age in itertools.product(PLAN['budgets'],PLAN['minimum_retry_sender_turns'][1:]):
        group = [r for r in comparisons if r['budget']==budget and r['retry_age']==age]
        changes = [r['delivered_relative_change'] for r in group]
        costs = [r['bytes_per_delivery_relative_change'] for r in group]
        by_age.append({'budget':budget,'retry_age':age,'paired_cases':len(group),
            'delivery_wins':sum(r['delivered_difference']>0 for r in group),
            'delivery_ties':sum(r['delivered_difference']==0 for r in group),
            'delivery_losses':sum(r['delivered_difference']<0 for r in group),
            'delivery_relative_min':min(changes),'delivery_relative_median':statistics.median(changes),'delivery_relative_max':max(changes),
            'bytes_per_delivery_relative_min':min(costs),'bytes_per_delivery_relative_median':statistics.median(costs),
            'bytes_per_delivery_relative_max':max(costs)})
    return {'schema':'qperiapt-multiparameter-native-sweep-v1','cases':rows,'paired_comparisons':comparisons,'by_age':by_age,
        'all_planned_cases_completed':len(rows)==360,'all_raw_traces_recounted':True,
        'scope':'finite opportunity/work outcomes; no elapsed-time comparison; loss-zero seeds replicate the same transport schedule with independently provisioned sessions'}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
    result=derive(ROOT/'sweep');body=json.dumps(result,indent=2,sort_keys=True)+'\n'
    target=ROOT/'sweep-summary.json'
    if args.check:
        audit.require(target.read_text()==body,'derived sweep summary differs')
    else:
        target.write_text(body)
        columns=['case','budget','retry_age','loss_percent','reorder_window','schedule_seed','status','committed','delivered',
            'committed_not_delivered','derived_owner_A','emitted_bytes','bytes_per_delivery','retry_application_frames',
            'retry_emissions_after_prior_logical_delivery','durable_image_revision_increments','physical_sync_data']
        with (ROOT/'sweep-summary.csv').open('w') as stream:
            writer=csv.DictWriter(stream,fieldnames=columns,extrasaction='ignore');writer.writeheader();writer.writerows(result['cases'])
    print(json.dumps({'status':'passed','cases':len(result['cases']),'comparisons':len(result['paired_comparisons']),'by_age':result['by_age']},indent=2))
if __name__=='__main__':main()
