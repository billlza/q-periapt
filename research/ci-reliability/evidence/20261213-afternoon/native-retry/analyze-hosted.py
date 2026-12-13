#!/usr/bin/env python3
"""Recompute only the retained 31-pair afternoon AMD 9V45 hosted cohort."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('repository', type=Path)
REPO = parser.parse_args().repository.resolve()
HEAD = 'a6f03e8ca10eb19a0abb9d99905366c4e117872c'
COMMIT = '9cc92e3ef2917a4658260654da91a08bc0dc5cb3'
TREE = '085c262c3bbb96341f5fe50db28b0025b2e2b8e9'
ARCHIVE = '16679226540.zip'
ARTIFACT_SHA256 = '8dc9dc7a3d67efbf9fe74d961db7f144746311d635785d168f40fbb111d41405'
PRIOR_PACKET = 'research/mlkem-backend-comparison/evidence/20261213-hosted-native/'
METHOD_COMMIT = '9a6043704ef07d5bbbf3d824c18813b62578ce38'

def git(*args):
    return subprocess.check_output(['git', '-C', str(REPO), *args])

spec = importlib.util.spec_from_file_location('paired_method', ROOT / 'paired-method.py')
method = importlib.util.module_from_spec(spec)
spec.loader.exec_module(method)
method_bytes = (ROOT / 'paired-method.py').read_bytes()
assert method_bytes == git('show', METHOD_COMMIT + ':' + PRIOR_PACKET + 'paired-method.py')
prior_analyzer = git('show', METHOD_COMMIT + ':' + PRIOR_PACKET + 'analyze-hosted.py')
assert hashlib.sha256((ROOT / ARCHIVE).read_bytes()).hexdigest() == ARTIFACT_SHA256
inputs, reports, original_files = {}, {}, {}
with zipfile.ZipFile(ROOT / ARCHIVE) as archive:
    assert archive.testzip() is None
    for name in archive.namelist():
        raw = archive.read(name)
        original_files[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        if name in ('timings.json', 'ubsan.json'):
            report = json.loads(raw)
            reports[name] = report
            source = report['source_identity']
            assert source['base_commit'] == COMMIT
            for manifest in (source['input_sha256'], report['comparison_input_sha256']):
                for path, digest in manifest.items():
                    if path in inputs:
                        assert inputs[path] == digest
                    inputs[path] = digest
    features = json.loads(archive.read('native-features.json'))
    assert features['native_admitted'] == 1
    assert archive.read('revisions.txt').decode().splitlines() == [COMMIT, TREE]

assert git('rev-parse', COMMIT + '^{tree}').decode().strip() == TREE
assert git('rev-parse', HEAD + '^{tree}').decode().strip() == TREE
source_checks = []
for path, expected in sorted(inputs.items()):
    data = git('show', COMMIT + ':' + path)
    actual = hashlib.sha256(data).hexdigest()
    assert actual == expected, (path, actual, expected)
    source_checks.append({'path': path, 'bytes': len(data), 'sha256': actual})

native, ubsan = reports['timings.json'], reports['ubsan.json']
for key in ('source_identity', 'comparison_input_sha256', 'vector_sha256', 'backend_order'):
    assert native[key] == ubsan[key]
for report in (native, ubsan):
    assert report['acvp_cases_per_backend'] == 180
    assert set(report['shake_boundary_cases_per_backend'].values()) == {154}
    assert set(report['research_keccak_four_state_cases'].values()) == {1634}
    assert set(report['upstream_keccak_four_state_cases'].values()) == {1634}
assert '-fsanitize=undefined' in ubsan['c_flags']
assert '-fno-sanitize-recover=all' in ubsan['c_flags']
assert native['benchmark']['pairs'] == native['permutation_benchmark']['pairs'] == 31
assert native['benchmark']['calls_per_batch'] == 512
assert native['permutation_benchmark']['calls_per_batch'] == 4096
assert len(native['backend_order']) == 7
for row in [*native['benchmark']['operations'].values(), native['permutation_benchmark']]:
    assert len(row['batches_in_backend_order']) == 31
    assert all(len(batch) == 7 for batch in row['batches_in_backend_order'])
# The raw permutation report retains orders; the complete-KEM report retains
# paired blocks and binds their generator through the checked comparison source.
orders = native['permutation_benchmark']['randomized_orders']
assert len(orders) == 31
assert all(sorted(order) == list(range(7)) for order in orders)

derived = method.summarize(native)
matches = 0
for operation, comparisons in derived.items():
    raw = native['permutation_benchmark'] if operation == 'four-state-permutation' else native['benchmark']['operations'][operation]
    for baseline, values in comparisons.items():
        original = raw['scheduled_comparisons'][baseline]
        assert abs(values['median_reference_over_candidate'] - original['median_baseline_over_scheduled']) < 1e-12
        assert values['candidate_wins'] == original['scheduled_wins']
        matches += 1
assert matches == 60
result = {
    'schema': 1,
    'repository': 'billlza/q-periapt',
    'workflow_run': 49054362368,
    'run_attempt': 2,
    'job': 151101984239,
    'artifact': 16679226540,
    'artifact_sha256': ARTIFACT_SHA256,
    'head_commit': HEAD,
    'actual_checkout_commit': COMMIT,
    'source_tree': TREE,
    'cpu': native['reported_cpu'],
    'compiler': native['compiler'],
    'cpu_affinity': native['cpu_affinity'],
    'observation_count': 1,
    'cohort_scope': 'Afternoon retry only; no prior AMD or Intel samples pooled',
    'pairs': 31,
    'whole_kem_calls_per_batch': 512,
    'permutation_calls_per_batch': 4096,
    'ratio_definition': 'reference time / research-transpose-inplace time within the same paired block',
    'method_source': {'commit': METHOD_COMMIT, 'path': PRIOR_PACKET+'paired-method.py', 'sha256': hashlib.sha256(method_bytes).hexdigest(), 'unchanged': True},
    'adapted_analyzer_source': {'commit': METHOD_COMMIT, 'path': PRIOR_PACKET+'analyze-hosted.py', 'sha256': hashlib.sha256(prior_analyzer).hexdigest()},
    'bootstrap': {'replicates': 20000, 'seed': 20261212, 'interval': 'percentile 95%, paired blocks; original method unchanged'},
    'qualification': {'profiles': 7, 'acvp_cases_per_profile': 180, 'shake_boundary_cases_per_profile': 154, 'four_state_cases_per_comparison': 1634, 'ubsan_passed': True},
    'comparisons_recomputed': matches,
    'original_archive_members': original_files,
    'source_inputs_checked': source_checks,
    'results': derived,
}
(ROOT / 'native-independent-recomputation.json').write_text(json.dumps(result, indent=2)+'\n')
print(json.dumps({'source_inputs': len(source_checks), 'comparisons_recomputed': matches, 'cpu': result['cpu'], 'pairs': 31, 'mlkem768': {k:v for k,v in derived.items() if k.startswith('768-')}}, indent=2))
