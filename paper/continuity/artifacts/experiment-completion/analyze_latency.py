#!/usr/bin/env python3
"""Retain every individual interval; resample complete session pairs or four-pair blocks."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import statistics

ROOT=Path(__file__).resolve().parent
def need(ok,message):
    if not ok:raise ValueError(message)
def quantile(values,p):return sorted(values)[math.ceil(p*len(values))-1]
def summary(values):
    return {'samples':len(values),'mean_ms':statistics.mean(values),'median_ms':statistics.median(values),
        'p95_ms':quantile(values,.95),'p99_ms':quantile(values,.99),'maximum_ms':max(values),'minimum_ms':min(values)}
def resample(groups,count,seed):
    rng=random.Random(seed);p95=[];p99=[];means=[]
    for _ in range(count):
        values=[]
        for _ in groups:values.extend(groups[rng.randrange(len(groups))])
        ordered=sorted(values);p95.append(ordered[math.ceil(.95*len(values))-1]);p99.append(ordered[math.ceil(.99*len(values))-1]);means.append(statistics.mean(values))
    return {'replicates':count,'seed':seed,'resampling_units':len(groups),
        'mean_percentile_95_interval_ms':[quantile(means,.025),quantile(means,.975)],
        'p95_percentile_95_interval_ms':[quantile(p95,.025),quantile(p95,.975)],
        'p99_percentile_95_interval_ms':[quantile(p99,.025),quantile(p99,.975)]}
def derive():
    raw=ROOT/'latency/delivery-raw.csv';rows=list(csv.DictReader(raw.open()))
    need(len(rows)==4096,'sample count')
    need([(int(r['pair']),int(r['sample'])) for r in rows]==[(i,j) for i in range(64) for j in range(64)],'ordered pair/sample inventory')
    need(sum(r['direction']=='i_to_r' for r in rows)==2048 and sum(r['direction']=='r_to_i' for r in rows)==2048,'direction balance')
    for row in rows:
        need(int(row['payload_bytes'])==1024 and int(row['ad_bytes'])==32,'payload/AD')
        need(int(row['wall_ns'])==int(row['sender_wall_ns'])+int(row['receiver_wall_ns']),'phase sum')
        need(all(int(row[f])>0 for f in ['wall_ns','process_cpu_ns','sender_wall_ns','receiver_wall_ns']),'positive timers')
    environment=json.loads((ROOT/'latency/environment.json').read_text())
    digest=hashlib.sha256(raw.read_bytes()).hexdigest()
    need(environment['exit_code']==0 and environment['raw_sha256']==digest,'execution/raw identity')
    groups=[[int(r['wall_ns'])/1e6 for r in rows if int(r['pair'])==i] for i in range(64)]
    blocks=[sum(groups[i:i+4],[]) for i in range(0,64,4)]
    return {'schema':'qperiapt-expanded-delivery-analysis-v1','raw_sha256':digest,'all_samples_retained':True,
        'quantile_rule':'nearest rank ceil(p*n); median arithmetic average of two middle intervals',
        'samples':4096,'session_pairs':64,'messages_per_pair':64,
        'metrics':{f:summary([int(r[f])/1e6 for r in rows]) for f in ['wall_ns','process_cpu_ns','sender_wall_ns','receiver_wall_ns']},
        'per_pair':[dict(pair=i,**summary(v)) for i,v in enumerate(groups)],
        'chronological_sections':[dict(pair_start=i,pair_end=i+15,**summary(sum(groups[i:i+16],[]))) for i in range(0,64,16)],
        'pair_cluster_resampling':resample(groups,4000,20261202),
        'four_consecutive_pair_block_resampling':resample(blocks,4000,20261203),
        'resampling_scope':'descriptive sensitivity to session clustering and short-range collection dependence; not a guarantee about future deployments or host nonstationarity'}
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args()
    result=derive();body=json.dumps(result,indent=2,sort_keys=True)+'\n';output=ROOT/'latency-summary.json'
    if args.check:need(output.read_text()==body,'latency summary mismatch')
    else:output.write_text(body)
    print(json.dumps({k:result[k] for k in ['samples','metrics','chronological_sections','pair_cluster_resampling','four_consecutive_pair_block_resampling']},indent=2))
if __name__=='__main__':main()
