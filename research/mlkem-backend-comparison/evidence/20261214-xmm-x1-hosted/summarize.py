#!/usr/bin/env python3
"""Verify the two original GitHub Actions archives and recompute x1, x4 and KEM estimates."""
import hashlib
import json
import math
from pathlib import Path
import random
from statistics import median
import sys
import zipfile

HERE = Path(__file__).resolve().parent
HEAD = 'f85cf6478563e9026f191fcfd217ff9ebc3b209c'
BASE = '4c024b5abb891e9607904098760093119c9310f5'
MERGE = '3c30f120674f55340a9cfc555c2d5513a6f08f45'
TREE = '737971be5d40c4198052f56737574e3c73ff579c'
XMM = 'research-xmm-x1-fused-x4'
FUSED = 'research-fused-theta-upstream-x1'
FULL = 'upstream-avx512-x1-x4'
AVX = 'forward-ntt-native-avx512-1'
NTT = 'forward-ntt-linux-x86-64'


def require(value, label):
    if not value:
        raise ValueError(label)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def get_reports():
    meta = json.loads((HERE / 'github-provenance.json').read_text())
    run = meta['run']
    require((run['id'], run['run_attempt'], run['conclusion'], run['head_sha']) ==
            (49423529005, 1, 'success', HEAD), 'run')
    require({job['id'] for job in meta['jobs']} == {152129830033, 152129830545}, 'jobs')
    for job in meta['jobs']:
        require(job['run_id'] == run['id'] and job['head_sha'] == HEAD and
                job['run_attempt'] == 1 and job['conclusion'] == 'success', 'job result')
    require(meta['base']['sha'] == BASE, 'base')
    for label, sha, parents in [('head', HEAD, [BASE]), ('merge', MERGE, [BASE, HEAD])]:
        item = meta[label]
        require(item['sha'] == sha and item['tree']['sha'] == TREE, label + ' revision')
        require([p['sha'] for p in item['parents']] == parents, label + ' parents')
    reports = {}
    require(len(meta['artifacts']) == 2 and {a['name'] for a in meta['artifacts']} == {AVX, NTT}, 'artifacts')
    for item in meta['artifacts']:
        name = item['name']
        path = HERE / (name + '.zip')
        require(item['workflow_run']['id'] == run['id'] and item['workflow_run']['head_sha'] == HEAD, name)
        require(path.stat().st_size == item['size_in_bytes'] and
                'sha256:' + digest(path.read_bytes()) == item['digest'], name + ' digest')
        with zipfile.ZipFile(path) as z:
            require(z.testzip() is None and z.read('revisions.txt').decode().splitlines() == [MERGE, TREE],
                    name + ' revision')
            if name == AVX:
                features = json.loads(z.read('native-features.json'))
                expected = ('avx2', 'bmi2', 'popcnt', 'ssse3', 'sse4.1', 'avx512f', 'avx512vl',
                            'avx512dq', 'native_admitted')
                require(features == dict.fromkeys(expected, 1), 'native CPU/OS gate')
            reports[name] = [json.loads(z.read(file)) for file in ('ubsan.json', 'timings.json')]
    return reports


def check(reports, checkout):
    u, t = reports[AVX]
    identity = u['source_identity']
    inputs = identity['input_sha256']
    encoded = ''.join(f'{k}\0{v}\n' for k, v in sorted(inputs.items())).encode()
    require(identity['base_commit'] == MERGE and digest(encoded) == identity['input_manifest_sha256']
            == '96854e7e8898d0c3697ec60595c4035d0a05108747bc952c66caade35d407933', 'compiler inputs')
    for name, pair in reports.items():
        for data in pair:
            src = data['source_identity'] if name == AVX else data
            require(all(v == src[k] for k, v in identity.items()), 'sources')
            require(data['vector_sha256'] == u['vector_sha256'], 'vectors')
            names = data['backend_order']
            require(len(set(names)) == len(names) == (10 if name == AVX else 7), 'profiles')
            require(data['acvp_cases_per_backend'] == 180, 'ACVP')
            require(data['shake_boundary_cases_per_backend'] == dict.fromkeys(names, 154), 'SHAKE')
            if name == AVX:
                for key in ('comparison_input_sha256', 'generated_fixture_sha256', 'cpu_affinity',
                            'compiler', 'reported_cpu', 'backend_order'):
                    require(data[key] == u[key], key)
                require(data['keccak_x1_serial_groups_of_four'] == dict.fromkeys((FULL, FUSED, XMM), 1634),
                        'serial x1 groups')
                four = data['research_keccak_four_state_cases'] | data['upstream_keccak_four_state_cases']
                require(four == dict.fromkeys(names[1:], 1634), 'x4')
            else:
                require(all(data[key] == 324 for key in ('polynomial_cases', 'three_layer_polynomial_cases',
                        'montgomery_polynomial_cases', 'combined_sse2_polynomial_cases')), 'polynomial checks')
                require(data['exhaustive_twiddle_products'] == 8323072, 'twiddle products')
    single = u['integrated_keccak_x1_calls']
    four = u['integrated_keccak_x4_calls']
    for left, right in [(single['research-xmm-x1'], single['fused-upstream-avx512-x1']), (four[XMM], four[FUSED])]:
        require(left == right and len(left) == 9 and min(left.values()) > 0, 'matched XMM routing')
    if checkout:
        vectors = {f'crates/q-periapt-backends/vectors/acvp-ml-kem-{n}.json': v
                   for n, v in t['vector_sha256'].items()}
        hashes = inputs | t['comparison_input_sha256'] | vectors
        require(len(hashes) == 163, 'input count')
        for path, value in hashes.items():
            full = (checkout / path).resolve()
            require(full.is_relative_to(checkout) and digest(full.read_bytes()) == value, path)


def summarize(names, group, seed):
    rows = group['batches_in_backend_order']
    orders = group['randomized_orders']
    require(len(orders) == len(rows) == 31, 'block count')
    rng = random.Random(seed)
    for order, row in zip(orders, rows):
        expected = list(range(len(names)))
        rng.shuffle(expected)
        require(order == expected and len(row) == len(names) and min(row) > 0, 'block order')
    target = names.index(XMM)
    result = {'median_ns': dict(zip(names, map(median, zip(*rows)))), 'versus': {}}
    for i, name in enumerate(names):
        if name == XMM:
            continue
        vals = [100 * (1 - row[target]/row[i]) for row in rows]
        ordered = sorted(vals)
        before = [v for v, order in zip(vals, orders) if order.index(target) < order.index(i)]
        after = [v for v, order in zip(vals, orders) if order.index(target) > order.index(i)]
        result['versus'][name] = {
            'reduction_pct': ordered[15], 'lower': ordered[9], 'upper': ordered[21],
            'wins': sum(v > 0 for v in vals), 'before_count': len(before),
            'median_when_before': median(before), 'median_when_after': median(after)}
    return result


if __name__ == '__main__':
    require(len(sys.argv) in (1, 2), 'usage: summarize.py [checkout-root]')
    reports = get_reports()
    check(reports, Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else None)
    data = reports[AVX][1]
    summary = {'coverage': 1 - 2*sum(math.comb(31,i) for i in range(10))/2**31,
               'cpu': data['reported_cpu'], 'compiler': data['compiler'], 'affinity': data['cpu_affinity']}
    for label, field in [('x1', 'single_permutation_benchmark'), ('x4', 'permutation_benchmark')]:
        g = data[field]
        require(g['pairs'] == 31 and g['calls_per_batch'] == 4096, 'permutation size')
        summary[label] = summarize(g['backend_order'], g, 20261212)
    kem = data['benchmark']
    require(kem['pairs'] == 31 and kem['calls_per_batch'] == 512, 'KEM size')
    for level in (512, 768, 1024):
        for index, op in enumerate(('keyGen', 'encap', 'decap')):
            label = f'{level}-{op}'
            summary[label] = summarize(data['backend_order'], kem['operations'][label], level+index)
    print(json.dumps(summary, indent=2))
