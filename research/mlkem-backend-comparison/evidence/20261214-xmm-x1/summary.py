#!/usr/bin/env python3
"""Recompute paired median reductions from the archived 31 randomized blocks."""
import hashlib
import json
from math import comb
from pathlib import Path
import random
from statistics import median

XMM = 'research-xmm-x1-fused-x4'
FUSED = 'research-fused-theta-upstream-x1'
FULL = 'upstream-avx512-x1-x4'
AVX2 = 'upstream-avx2'
MIXED = 'research-scheduled-upstream-x1'
ROOT = Path(__file__).resolve().parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check(data):
    names = data['backend_order']
    require(len(names) == len(set(names)) == 10 and names[-1] == XMM, 'profile mismatch')
    require(data['acvp_cases_per_backend'] == 180, 'ACVP count')
    require(data['shake_boundary_cases_per_backend'] == dict.fromkeys(names, 154), 'SHAKE counts')
    for key in ('research_keccak_four_state_cases', 'upstream_keccak_four_state_cases',
                'keccak_x1_serial_groups_of_four'):
        require(set(data[key].values()) == {1634}, key)
    require(set(data['keccak_x1_serial_groups_of_four']) == {XMM, FUSED, FULL}, 'x1 controls')
    require(XMM in data['research_keccak_four_state_cases'], 'x4 checks')
    require(data['source_identity']['input_manifest_sha256'] ==
            '96854e7e8898d0c3697ec60595c4035d0a05108747bc952c66caade35d407933', 'compiler source')
    if 'integrated_keccak_x1_calls' in data:
        singles = data['integrated_keccak_x1_calls']
        fours = data['integrated_keccak_x4_calls']
        require(singles['research-xmm-x1'] == singles['fused-upstream-avx512-x1'], 'x1 routing')
        require(fours[XMM] == fours[FUSED], 'x4 routing')
        for mapping in (singles, fours):
            require(all(len(d) == 9 and min(d.values()) > 0 for d in mapping.values()), 'call counts')


def summarize(names, group, seed):
    rows = group['batches_in_backend_order']
    require(len(rows) == len(group['randomized_orders']) == 31, 'block count')
    rng = random.Random(seed)
    for row, order in zip(rows, group['randomized_orders']):
        expected = list(range(len(names)))
        rng.shuffle(expected)
        require(order == expected and len(row) == len(order) and min(row) > 0, 'block order')
    target = names.index(XMM)
    result = {'median_ns': dict(zip(names, map(median, zip(*rows)))), 'versus': {}}
    for i, name in enumerate(names):
        if name == XMM:
            continue
        values = sorted(100*(1 - row[target]/row[i]) for row in rows)
        result['versus'][name] = {'reduction_pct': values[15], 'lower': values[9],
                                  'upper': values[21], 'wins': sum(value > 0 for value in values)}
    return result


def process(data):
    result = {}
    for label, key in [('x1', 'single_permutation_benchmark'), ('x4', 'permutation_benchmark')]:
        g = data[key]
        require(g['pairs'] == 31 and g['calls_per_batch'] == 4096, 'permutation shape')
        result[label] = summarize(g['backend_order'], g, 20261212)
    results = data['benchmark']
    require(results['pairs'] == 31 and results['calls_per_batch'] == 512, 'KEM shape')
    for level in (512, 768, 1024):
        for i, op in enumerate(('keyGen', 'encap', 'decap')):
            key = f'{level}-{op}'
            result[key] = summarize(data['backend_order'], results['operations'][key], level+i)
    return result


if __name__ == '__main__':
    raw = [json.loads((ROOT / name).read_text()) for name in
           ('1-ubsan.json', '2-benchmark.json', '3-benchmark.json')]
    for data in raw:
        check(data)
        for k in ('backend_order', 'source_identity', 'vector_sha256', 'comparison_input_sha256',
                  'generated_fixture_sha256', 'compiler', 'reported_cpu', 'cpu_affinity'):
            require(data[k] == raw[0][k], k)
    for k in ('library_sha256', 'c_flags'):
        require(raw[1][k] == raw[2][k], k)
    for k in ('permutation_benchmark', 'single_permutation_benchmark'):
        require(raw[1][k]['final_state_sha256'] == raw[2][k]['final_state_sha256'], k)
    print(json.dumps({'coverage': 1 - 2*sum(comb(31,i) for i in range(10))/2**31,
                      '2-benchmark': process(raw[1]), '3-benchmark': process(raw[2])}, indent=2))
