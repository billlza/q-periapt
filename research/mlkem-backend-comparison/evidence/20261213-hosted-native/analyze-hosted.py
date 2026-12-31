from pathlib import Path
import hashlib
import importlib.util
import json
import argparse
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description='Recompute the retained hosted operator comparisons')
parser.add_argument('repository', type=Path)
REPO = parser.parse_args().repository.resolve()
COMMIT = '2997e3ee4a3ea5e613fda12a64a995e24c37e6e1'
TREE = '7e0826f17125077d79c59471b31b1e4b08465cd0'
spec = importlib.util.spec_from_file_location('paired_method', ROOT / 'paired-method.py')
method = importlib.util.module_from_spec(spec)
spec.loader.exec_module(method)
archives = ['ntt-native-16644205770.zip', 'ntt-portable-16643822204.zip']
inputs = {}
reports = {}
original_files = {}
for archive in archives:
    with zipfile.ZipFile(ROOT / archive) as z:
        for name in ['timings.json', 'ubsan.json']:
            raw = z.read(name)
            original_files[archive + '/' + name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
            report = json.loads(raw)
            reports[archive + '/' + name] = report
            source = report.get('source_identity', report)
            assert source['base_commit'] == COMMIT
            for manifest in [source['input_sha256'], report.get('comparison_input_sha256', {})]:
                for path, digest in manifest.items():
                    if path in inputs:
                        assert inputs[path] == digest
                    inputs[path] = digest

actual_tree = subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', COMMIT + '^{tree}']).decode().strip()
assert actual_tree == TREE
source_checks = []
for path, digest in sorted(inputs.items()):
    data = subprocess.check_output(['git', '-C', str(REPO), 'show', COMMIT + ':' + path])
    actual = hashlib.sha256(data).hexdigest()
    assert actual == digest, (path, actual, digest)
    source_checks.append({'path': path, 'bytes': len(data), 'sha256': actual})

native = reports[archives[0] + '/timings.json']
ubsan = reports[archives[0] + '/ubsan.json']
assert native['source_identity'] == ubsan['source_identity']
assert native['acvp_cases_per_backend'] == ubsan['acvp_cases_per_backend'] == 180
assert set(native['shake_boundary_cases_per_backend'].values()) == {154}
assert set(ubsan['shake_boundary_cases_per_backend'].values()) == {154}
assert set(native['research_keccak_four_state_cases'].values()) == {1634}
assert set(ubsan['research_keccak_four_state_cases'].values()) == {1634}
derived = method.summarize(native)
matches = 0
for operation, comparisons in derived.items():
    raw = native['permutation_benchmark'] if operation == 'four-state-permutation' else native['benchmark']['operations'][operation]
    for baseline, values in comparisons.items():
        original = raw['scheduled_comparisons'][baseline]
        assert abs(values['median_reference_over_candidate'] - original['median_baseline_over_scheduled']) < 1e-12
        assert values['candidate_wins'] == original['scheduled_wins']
        matches += 1
result = {
    'schema': 1,
    'head_commit': '86b0282f0a6cdd93d2b4f01152d4ba8fe4524a3b',
    'actual_checkout_commit': COMMIT,
    'source_tree': TREE,
    'cpu': native['reported_cpu'],
    'compiler': native['compiler'],
    'observation_count': 1,
    'pairs': native['benchmark']['pairs'],
    'whole_kem_calls_per_batch': native['benchmark']['calls_per_batch'],
    'permutation_calls_per_batch': native['permutation_benchmark']['calls_per_batch'],
    'ratio_definition': 'reference time / research-transpose-inplace time within the same paired block',
    'method_source': {'commit': '86b0282f0a6cdd93d2b4f01152d4ba8fe4524a3b', 'path': 'research/mlkem-backend-comparison/evidence/20261212-schedule/summarize.py', 'sha256': hashlib.sha256((ROOT / 'paired-method.py').read_bytes()).hexdigest()},
    'bootstrap': {'replicates': 20000, 'seed': 20261212, 'interval': 'percentile 95%, paired blocks; original method unchanged'},
    'comparisons_recomputed': matches,
    'original_report_files': original_files,
    'source_inputs_checked': source_checks,
    'results': derived,
}
(ROOT / 'native-independent-recomputation.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'source_inputs': len(source_checks), 'comparisons_recomputed': matches, 'cpu': result['cpu'], 'mlkem768': {k:v for k,v in derived.items() if k.startswith('768-')}}, indent=2))
