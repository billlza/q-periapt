"""Paired native C ABI tests. Run with --help or use --replay EXISTING_DIRECTORY."""
# SPDX-License-Identifier: Apache-2.0 OR MIT
import argparse
import base64
import csv
import datetime
import gzip
import hashlib
import io
import itertools
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import zlib
from collections import Counter, defaultdict
from pathlib import Path

if not __debug__:
    raise RuntimeError("run without -O")

ROOT = Path(__file__).resolve().parent
HEAD = 'crates/q-periapt-ffi/include/q_periapt.h'
FIXTURE = 'bindings/c/signed_policy_fixture.h'
DIGESTS = {
    HEAD: 'c316764d94970649d5bc8d613352ea2a5abc13a1c282466fa05d7e43e590d8ed',
    FIXTURE: '7941aac4f08bda1daaa632de7bb8ae1e4983cd8fe3bd42b75f4fac85c8f4e41c',
}
NS = 1_000_000_000
median = statistics.median


def sha(data):
    return hashlib.sha256(data).hexdigest()


def info(p):
    data = p.read_bytes()
    return dict(name=p.name, size=len(data), sha256=sha(data))


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def plan(roles, blocks):
    orders = list(itertools.permutations(roles))
    assert 2 <= len(roles) <= 3 and blocks > 0 and blocks % len(orders) == 0
    for b in range(blocks):
        row = orders[b % len(orders)]
        for i, role in enumerate(row + row[::-1]):
            yield b, i, role, int((i >= len(row)) ^ bool(b % 2))


def build(repo, tmp):
    source = tmp/'client.rs'
    shutil.copyfile(ROOT/'client.rs', source)
    inputs = {k: (repo/k).read_text(encoding='utf-8').encode('utf-8') for k in DIGESTS}
    assert {k: sha(data) for k, data in inputs.items()} == DIGESTS
    for name in ('POLICY_TOML', 'SIGNATURE', 'VERIFICATION_KEY'):
        text = inputs[FIXTURE].decode().split('QP_TEST_' + name + '[] = {')[1].split('};')[0]
        (tmp/(name+'.bin')).write_bytes(bytes(int(x,16) for x in re.findall(r'0x[0-9a-f]{2}',text)))
    exe = tmp/('client.exe' if os.name == 'nt' else 'client')
    flags = ['--edition', '2024', '-O', '-C', 'panic=abort', '-Dwarnings']
    subprocess.run(['rustc', *flags, source, '-o', exe], cwd=repo, check=True)
    return exe, flags


def measure(args):
    libs = {}
    for item in args.lib:
        name, path = item.split('=', 1)
        assert re.fullmatch(r'[a-zA-Z0-9_-]+', name) and name not in libs
        libs[name] = Path(path).resolve(strict=True)
    assert len(set(libs.values())) == len(libs)
    order = list(plan(libs, args.blocks))
    repo = args.repo.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    raw = out/'raw'
    raw.mkdir()
    for name in ('client.rs','run.py'):
        shutil.copyfile(ROOT/name, out/name)
    compiler = subprocess.check_output(['rustc', '-vV'], cwd=repo, text=True).strip()
    print(compiler, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        exe, flags = build(repo, Path(tmp))
        meta = dict(started=utc(), host=platform.system(), release=platform.release(),
                    arch=platform.machine(), cpu=platform.processor(), cpus=os.cpu_count(),
                    flags=flags, compiler=compiler, libraries={k:info(p) for k,p in libs.items()},
                    blocks=args.blocks, client=info(exe), sources={p:info(out/p) for p in ('run.py','client.rs')},
                    writer_clock={'Linux':'CLOCK_THREAD_CPUTIME_ID','Windows':'GetThreadTimes'}.get(platform.system(),'unavailable'),
                    headers=DIGESTS, results={})
        print('Libraries', json.dumps(meta['libraries']), flush=True)
        for b, i, role, rev in order:
            data = subprocess.check_output([exe, libs[role], str(rev)], timeout=240)
            name = f'b{b:03}-{i}-{role}.csv.gz'
            (raw/name).write_bytes(gzip.compress(data, compresslevel=6, mtime=0))
            meta['results'][name] = sha(data)
            if i == 0:
                print(f'ABI reads/writer block {b+1}/{args.blocks}, {data.splitlines()[0].decode()}', flush=True)
        assert meta['libraries'] == {k:info(p) for k,p in libs.items()}
        meta['finished'] = utc()
        (out/'manifest.json').write_text(json.dumps(meta, indent=2)+'\n',encoding='utf-8')
    return out


def percentile(hist, num, den=1000):
    goal = (sum(hist.values())*num+den-1)//den
    running = 0
    for ns, count in sorted(hist.items()):
        running += count
        if running >= goal:
            return ns
    raise ValueError('empty histogram')


def parse(data, rev, host):
    lines = iter(csv.reader(io.StringIO(data.decode('ascii'))))
    first = next(lines)
    assert first[0] == 'meta'
    cpus, freq, p50, p99 = map(int, first[1:])
    assert cpus > 0 and (freq > 0) == (host == "Windows") and 0 <= p50 <= p99
    rows = [('independent',n) for n in (1,4,8)] + [('shared',n) for n in (4,8)]
    rows += [('mixed',n) for n in (3,4,max(5,cpus))]
    if rev:
        rows.reverse()
    for label,n in rows:
        assert next(lines) == ['case', label, str(n)]
        rr = []
        for _ in range(n):
            r = next(lines)
            assert r[0] == 'reader'
            b,e,s,t,ops,extra = map(int, r[1:])
            assert 0 <= b < e <= s < t and ops > 0 and extra >= 0
            if label == 'mixed':
                assert ops % 16 == extra % 16 == 0 and extra > 0
            else:
                assert ops == 65536 and extra % 16 == 0
            rr.append((b,e,s,t,ops,extra))
        begins,ends,starts,stops,counts,_ = zip(*rr)
        assert max(ends) <= min(starts)
        span = max(ends)-min(begins)
        ops = sum(counts)*NS/span
        readers = 0
        other = list(rr)
        cpu0 = cpu1 = wall0 = wall1 = 0
        if label == 'mixed':
            w = next(lines)
            assert w[0] == 'writer'
            b,e,s,t,writes,cpu0,cpu1 = map(int, w[1:])
            assert 0 <= b < e <= s < t and writes == 1024 and min(cpu0,cpu1) >= 0
            if host == 'Linux':
                assert min(cpu0,cpu1) > 0, 'missing writer thread CPU time'
            elif host != 'Windows':
                assert cpu0 == cpu1 == 0
            assert max(e,*ends) <= min(s,*starts)
            wall0, wall1 = e-b, t-s
            readers, ops = ops, writes*NS/wall0
            other.append((b,e,s,t,0,0))
        def overlap(k):
            return max(0, min(a[k+1] for a in other)-max(a[k] for a in other)) / (
                max(a[k+1] for a in other)-min(a[k] for a in other))
        hist = Counter()
        remaining = 1024 if label == 'mixed' else 8192*n
        while remaining:
            h = next(lines)
            assert h[0] == 'h'
            ns, count = map(int,h[1:])
            assert ns >= 0 and ns not in hist and 0 < count <= remaining
            hist[ns] = count
            remaining -= count
        if label == 'mixed':
            assert sum(x*c for x,c in hist.items()) <= t-s
        group = f'{label}_{n}' + ('r1w' if label=='mixed' else 't')
        yield group, hist, (ops, readers), (cpus,freq,p50,p99,overlap(0),overlap(2),cpu0,cpu1,wall0,wall1)
    assert list(lines) == [['end']]


def metrics(hist):
    return dict(samples=sum(hist.values()),p50_ns=percentile(hist,500),p99_ns=percentile(hist,990),
                p999_ns=percentile(hist,999),max_ns=max(hist),
                gt1ms=sum(c for ns,c in hist.items() if ns>1_000_000))


def render(root):
    meta = json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    roles = list(meta['libraries'])
    blocks = meta['blocks']
    assert meta['headers'] == DIGESTS
    assert set(meta['sources']) == {'client.rs','run.py'}
    for name, rec in meta['sources'].items():
        assert info(root/name) == rec
    pooled = defaultdict(Counter)
    values = defaultdict(list)
    series = []
    tails = []
    expected = set()
    timers = set()
    for b, i, role, rev in plan(roles,blocks):
        name = f'b{b:03}-{i}-{role}.csv.gz'
        expected.add(name)
        data = gzip.decompress((root/'raw'/name).read_bytes())
        assert sha(data) == meta['results'][name]
        for group, hist, (ops, readers), extra in parse(data,rev,meta['host']):
            if group.startswith('mixed_'):
                ordered=sorted(hist.elements())
                assert len(ordered)==1024
                tails.append(dict(block=b,position=i,role=role,group=group,ceiling=ordered[-129],largest_ns=' '.join(map(str,ordered[-128:]))))
            timers.add(extra[:2])
            pooled[group,role].update(hist)
            row = dict(block=b,position=i,role=role,reverse=rev,group=group,ops_s=ops,reader_ops_s=readers)
            row.update(metrics(hist))
            row.update(zip('cpus qpc_hz timer50_ns timer99_ns overlap timed_overlap writer_cpu0_ns writer_cpu1_ns writer_wall0_ns writer_wall1_ns'.split(),extra))
            series.append(row)
            for metric in ['ops_s','p50_ns','p99_ns','p999_ns','gt1ms']+(['reader_ops_s'] if readers else []):
                values[group,metric,role,b].append(row[metric])
    assert len(timers)==1 and expected==set(meta['results'])=={p.name for p in (root/'raw').iterdir()}
    assert len(pooled)==8*len(roles)
    pairs = []
    summary = []
    for group, metric in sorted({k[:2] for k in values}):
        for ref, cand in itertools.combinations(roles,2):
            a,b,gains = [],[],[]
            absolute = metric=='gt1ms'
            for block in range(blocks):
                x,y = (values[group,metric,r,block] for r in (ref,cand))
                assert len(x)==len(y)==2
                x,y = sum(x)/2,sum(y)/2
                a.append(x)
                b.append(y)
                if absolute:
                    gain = x-y
                elif metric.endswith('_s'):
                    gain = (y/x-1)*100
                else:
                    gain = (1-y/x)*100 if x else None
                if gain is not None:
                    gains.append(gain)
                pairs.append(dict(group=group,metric=metric,reference=ref,candidate=cand,block=block,
                                  ref_value=x,cand_value=y,gain=gain))
            summary.append(dict(group=group,metric=metric,reference=ref,candidate=cand,
                                ref_value=median(a),cand_value=median(b),gain=median(gains) if len(gains)==blocks else None,
                                unit='events_saved' if absolute else 'pct',wins=sum(g>0 for g in gains),
                                ties=sum(g==0 for g in gains),valid=len(gains),blocks=blocks))
    totals = [dict(group=g,role=r,**metrics(h)) for (g,r),h in sorted(pooled.items())]
    return {'tail.csv':tails,'summary.csv':summary, 'pooled.csv':totals, 'paired.csv':pairs, 'byprocess.csv':series}


def serialize(rows):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(rows[0]),lineterminator='\n')
    writer.writeheader()
    for row in rows:
        writer.writerow({k:(round(v,6) if isinstance(v,float) else v) for k,v in row.items()})
    return output.getvalue().encode('ascii')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path)
    p.add_argument('--lib',action='append',metavar='name=path')
    p.add_argument('--blocks',type=int,default=6)
    p.add_argument('--out',type=Path)
    p.add_argument('--replay',type=Path)
    args=p.parse_args()
    if not args.replay and not (args.repo and args.lib and args.out):
        p.error('supply --repo, --lib, --out or use --replay')
    root=args.replay or measure(args)
    tables=render(root)
    for name,rows in tables.items():
        val=serialize(rows)
        if args.replay:
            assert (root/name).read_bytes()==val
        else:
            (root/name).write_bytes(val)
        if name in ('summary.csv','pooled.csv'):
            print(val.decode(),end='')
    if not args.replay:
        for name in ['summary.csv','pooled.csv','paired.csv','byprocess.csv','manifest.json','tail.csv']:
            val=(root/name).read_bytes()
            key=root.name+'/'+name
            print('FILE_START',key,sha(val))
            encoded=base64.b64encode(zlib.compress(val,9)).decode('ascii')
            for i in range(0,len(encoded),1200):
                print('FILE_CHUNK',key,i,encoded[i:i+1200])
    print('Verified all ABI process and paired results', flush=True)


if __name__ == '__main__':
    main()
