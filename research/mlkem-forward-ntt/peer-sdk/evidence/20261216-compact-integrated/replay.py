"""Replay the extracted timing lines and require the same output as CI."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent

def verify(host, paired, tmp, candidate=False):
    tag = 'integrated' if paired else 'candidate' if candidate else 'baseline'
    rows = (here / f'{tag}-{host}.txt').read_text().splitlines()
    triple = {'x86_64':'x86_64-unknown-linux-gnu', 'arm64':'aarch64-unknown-linux-gnu', 'apple':'aarch64-apple-darwin'}[host]
    if rows.count('host: ' + triple) != 1:
        raise ValueError('host')
    labels = ('AB','BA') if paired else ('Compact','Full')
    start = 'QP_LAYOUT,' if paired else 'QP_TABLE,'
    slots = [i for i, r in enumerate(rows) if r.startswith(start)]
    if [rows[i] for i in slots] != [start + l for l in labels for _ in range(2)]:
        raise ValueError('placement order')
    backends = [r for r in rows if r.startswith('QP_BACKEND,')]
    if len(backends) != 4 or len(set(backends)) != 1:
        raise ValueError('backend')
    if sum(r.startswith('QP_ROW,') for r in rows) != (640 if paired else 1152):
        raise ValueError('total blocks')
    for j,i in enumerate(slots):
        label = labels[j//2]
        seed = 203040 + j%2
        end = next(k for k in range(i, len(rows)) if rows[k].startswith('test result: ok. 1 passed; 0 failed;'))
        data = rows[i:end+1]
        sizes = 'QP_SIZES,6184,' + ('30720' if label=='Full' else '20480')
        if data[1:3] != [sizes,backends[0]]:
            raise ValueError('sizes/backend')
        (tmp / f'{label}-{seed}.log').write_text('\n'.join(data)+'\n')
    def replay(script, name):
        return subprocess.check_output([sys.executable, '-I','-S','-B',str(here / script),str(tmp / name)],text=True).splitlines()
    print(host, tag, backends[0])
    if paired:
        actual = replay('verify.py', '')
        expected = [backends[0]] + [x for x in rows if x.startswith(('warm ', 'short ', 'medium ', 'long ', 'extended ', 'Paired SDK calls '))]
        if expected != actual:
            raise ValueError('integrated summary mismatch')
        for line in actual[1:]:
            print(line)
    else:
        expected = [x for x in rows if x.startswith(('203040 ', '203041 ', 'Matched pairs '))]
        for j,label in enumerate(labels):
            lines = replay('baseline.py', label)
            if len(lines)!=19 or expected[j*19:j*19+19]!=lines or len(expected)!=38:
                raise ValueError('baseline summary mismatch')
            print(label)
            for line in lines:
                print(line)
    return backends[0]
for host in ('x86_64','arm64','apple'):
    with TemporaryDirectory() as d:
        path = Path(d)
        b = verify(host, False, path)
        if host != 'apple' and verify(host, False, path, True) != b:
            raise ValueError('different candidate backend')
        if host in ["apple"] and verify(host, True, path) != b:
            raise ValueError('different backends')
