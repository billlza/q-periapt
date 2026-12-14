#!/usr/bin/env python3
"""Check archival bindings. An optional checkout path also verifies every compiler input."""
import hashlib
import json
from pathlib import Path
import re
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
XMM = 'research-xmm-x1-fused-x4'
FUSED = 'research-fused-theta-upstream-x1'


def require(test, detail):
    if not test:
        raise ValueError(detail)


def load(name):
    return json.loads((HERE / name).read_text())


def git_id(kind, raw):
    # SHA-1 is the identifier in this Git repository. SHA-256 binds file bytes.
    header = f'{kind} {len(raw)}\0'.encode()
    return hashlib.sha1(header + raw, usedforsecurity=False).hexdigest()


def tree_id(leaves):
    directories = {}
    for path, (mode, oid) in leaves.items():
        directory, _, name = path.rpartition('/')
        directories.setdefault(directory, {})[name] = (mode.lstrip('0'), oid)
        while directory:
            directory = directory.rpartition('/')[0]
            directories.setdefault(directory, {})
    for directory in sorted(directories, key=len, reverse=True):
        names = directories[directory]
        order = sorted(names, key=lambda n: (n + '/' if names[n][0] == '40000' else n).encode())
        raw = b''.join(f'{names[n][0]} {n}\0'.encode() + bytes.fromhex(names[n][1]) for n in order)
        oid = git_id('tree', raw)
        if directory == '':
            return oid
        parent, _, name = directory.rpartition('/')
        require(name not in directories[parent], 'duplicate tree ' + directory)
        directories[parent][name] = ('40000', oid)


def verify_revisions(report, checkout):
    mapping = load('source-binding.json')
    inputs = mapping['compiler_and_comparison_input_git']
    now = inputs | mapping['extra_noncompiled_subset_files']
    prior = now.copy()
    for path, old in mapping['parent_replacements'].items():
        if old is None:
            del prior[path]
        else:
            prior[path] = old
    for key, files in [('parent', prior), ('source', now)]:
        payload = mapping[f'local_{key}_object']
        require(payload.startswith('tree ' + tree_id(files) + '\n'), key + ' subset tree')
        require(not set(files).intersection(mapping['tree_siblings']), key + ' proof overlap')
        require(tree_id(files | mapping['tree_siblings']) == mapping[f'{key}_tree'], key + ' GitHub tree')
    parent_sha = git_id('commit', mapping['local_parent_object'].encode())
    require('parent ' + parent_sha + '\n' in mapping['local_source_object'], 'subset chain')
    local_sha = git_id('commit', mapping['local_source_object'].encode())
    identity = report['source_identity']
    require(local_sha == identity['base_commit'], 'subset commit')
    hashes = identity['input_sha256']
    buf = ''.join(f'{path}\0{digest}\n' for path, digest in sorted(hashes.items())).encode()
    require(hashlib.sha256(buf).hexdigest() == identity['input_manifest_sha256'], 'compiler input digest')
    vectors = {f'crates/q-periapt-backends/vectors/acvp-ml-kem-{level}.json': value
               for level, value in report['vector_sha256'].items()}
    all_hashes = hashes | report['comparison_input_sha256'] | vectors
    require(set(inputs) == set(all_hashes) and len(inputs) == 163, 'compiler + harness + vector inputs')
    if checkout:
        for path, digest in all_hashes.items():
            full = (checkout / path).resolve()
            require(full.is_relative_to(checkout), 'checkout path')
            contents = full.read_bytes()
            require(hashlib.sha256(contents).hexdigest() == digest, 'SHA-256 ' + path)
            require(git_id('blob', contents) == inputs[path][1], 'Git blob ' + path)


def instructions(text):
    listing = []
    for line in text.splitlines():
        if re.match(r'^ *[0-9a-f]+:', line):
            line = line.split(':\t')[-1]
            line = re.sub(r'\[rip\+0x[0-9a-f]+\].*<qpn_keccak_round_constants>', '[round_constants]', line)
            line = re.sub(r'[0-9a-f]+ <qpn_keccak_avx512_four\+', '<qpn_keccak_avx512_four+', line)
            listing.append(line)
    return listing


def verify_binaries(data):
    machine = load('machine-code.json')
    require(machine['rebuilt_binary_sha256'] == data['library_sha256'], 'rebuilt binaries')
    require(not any(machine['benchmark_stderr'].values()), 'stderr')
    asm = machine['disassembly']
    a = instructions(asm[XMM]['x4'])
    require(len(a) == 309 and a == instructions(asm[FUSED]['x4']), 'x4 instructions')
    single = instructions(asm[XMM]['x1'])
    require(not re.search('ymm|zmm', '\n'.join(single)), 'x1 vector width')
    jumps = [s for s in single if s.startswith(('j', 'call'))]
    require(len(jumps) == 1 and jumps[0].startswith('jne'), 'x1 branches')
    stack = sorted(re.findall(r'\[rsp-0x([0-9a-f]+)\]', '\n'.join(single)))
    require(stack == ['18', '18', '28', '28'], 'x1 stack offsets')
    for size, filename in [(4, 'base-ubsan.json'), (7, 'schedule-ubsan.json')]:
        other = load(filename)
        require(other['backend_order'] == data['backend_order'][:size], 'control order')
        require(other['acvp_cases_per_backend'] == 180, 'control ACVP')
        require(other['source_identity'] == data['source_identity'], 'control inputs')


def verify_pilots():
    samples = load('pilots.json')['pilots']
    require(set(samples) == {'rows', 'diagonal', 'xmm'}, 'pilot labels')
    for name, sample in samples.items():
        raw = sample['raw']
        encoded = (json.dumps(raw, indent=2) + '\n').encode()
        require(hashlib.sha256(encoded).hexdigest() == sample['raw_sha256'], name + ' report')
        require(hashlib.sha256(sample['packed.h'].encode()).hexdigest() == raw['candidate'], name + ' header')
        require(len(raw['raw_ns']) == 31 and raw['vs_scalar_groups_of_four'] == 1634, name + ' shape')
        value = median(100 * (1 - b/a) for a, b in raw['raw_ns'])
        require(value == raw['median_reduction_percent'], name + ' reduction')


if __name__ == '__main__':
    require(len(sys.argv) in (1, 2), 'usage: verify.py [checkout-root]')
    checkout = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else None
    benchmark = load('2-benchmark.json')
    verify_revisions(benchmark, checkout)
    verify_binaries(benchmark)
    verify_pilots()
    print('Verified parent and source trees, local commit chain, binaries, retained controls and pilots.')
    if checkout:
        print('Verified all 163 SHA-256 and Git blob pairs against the checkout.')
