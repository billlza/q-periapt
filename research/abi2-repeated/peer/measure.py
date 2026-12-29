# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Build-time checks, balanced C/JVM cycles and read-only replay on CPython 3.10+."""
import csv
import hashlib
import io
import os
from pathlib import Path
import random
import statistics
import subprocess
import sys

ROLES = ('direct', 'enabled', 'basic', 'compact')
CASES = [('rotate', n, (128+n-1)//n) for n in (1,2,3,4,6,8,9,10,11,12,16,32)] + [('steady',1,256)]
LANGS = ('c','jni')
KEYS = ['block','provider','language','order','role','direction']
LOADS = ['ffi_loaded','jni_loaded','ffi_sha256','jni_sha256']
SAMPLE = ['case','messages','batches','ns']
DARWIN = sys.platform=='darwin'
FFI = 'libq_periapt_ffi.2.dylib' if DARWIN else 'libq_periapt_ffi.so.2'
JNI = 'libqperiapt_jni_abi2.'+ ('dylib' if DARWIN else 'so')


def providers(out):
    names=(out/'providers').read_text().splitlines()
    assert names and len(set(names))==len(names) and set(names)<=set(('default','aws'))
    return names


def writer(stream):
    return csv.writer(stream,lineterminator='\n')


def fingerprint(root):
    paths=sorted(f for directory in ('classes','fixture') for f in (root/directory).rglob('*') if f.is_file())
    paths += [root/p/r/f for p in providers(root/'results') for r in ROLES for f in (FFI,JNI,'cycle')]
    h=io.StringIO()
    w=writer(h)
    w.writerow(['path','bytes','sha256'])
    for path in paths:
        w.writerow([path.relative_to(root).as_posix(),path.stat().st_size,hashlib.sha256(path.read_bytes()).hexdigest()])
    return h.getvalue()


def manifest(out):
    with (out/'inputs.csv').open() as f:
        rows=list(csv.DictReader(f))
    result={r['path']:r['sha256'] for r in rows}
    assert len(result)==len(rows) and all(int(r['bytes'])>0 and len(r['sha256'])==64 for r in rows)
    for prefix in ('libqperiapt_jni_abi2.','cycle'):
        assert len(set(h for name,h in result.items() if Path(name).name.startswith(prefix)))==1
    for p in providers(out):
        ffi={name.split('/')[1]:h for name,h in result.items() if name.startswith(p+'/') and Path(name).name.startswith('libq_periapt_ffi.')}
        assert sorted(ffi)==sorted(ROLES)
        # The unused dependency may be removed by the linker, but active
        # preparation variants must differ from each other and both controls.
        assert ffi['basic']!=ffi['compact'] and not {ffi['direct'],ffi['enabled']}.intersection((ffi['basic'],ffi['compact']))
    return result


def sequence(names,blocks):
    # Each role occupies each position equally. One forward and one reverse
    # process per role in every paired block, with complementary arm order.
    assert blocks >= 4 and blocks%4==0
    for b in range(blocks):
        order=tuple(ROLES[(b+x)%4] for x in (0,1,3,2))
        for i,p in enumerate(names if b%2==0 else names[::-1]):
            for lang in (LANGS if (b+i)%2==0 else LANGS[::-1]):
                for pos,r in enumerate(order+order[::-1]):
                    yield b,p,lang,pos,r,('forward' if (pos<4)==(b%2==0) else 'reverse')


def launch(root,inputs,p,lang,r,direction):
    d=root/p/r
    cmd=[str(d/'cycle'),direction]
    if lang=='jni':
        cmd=[(root/'java-path').read_text().strip(),'-Xms96m','-Xmx96m','-XX:+UseSerialGC']
        if direction=='check':
            cmd.append('-Xcheck:jni')
        cmd.extend(['-Djava.library.path='+str(d),'-cp',str(root/'classes'),
                    'dev.qperiapt.android.PeerCycles',str(root/'fixture'),direction])
    env=os.environ.copy()
    for name in ('DYLD_INSERT_LIBRARIES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_LIBRARY_PATH',
                 'JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','LD_DEBUG_OUTPUT'):
        env.pop(name,None)
    env['LC_ALL']='C'
    if DARWIN:
        env.update(DYLD_PRINT_LIBRARIES='1',DYLD_LIBRARY_PATH=str(d))
    else:
        env.update(LD_DEBUG='libs',LD_LIBRARY_PATH=str(d))
    cp=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=60)
    if cp.returncode!=0:
        print(cp.stdout[-1000:],cp.stderr[-2400:],file=sys.stderr)
        raise RuntimeError((p,lang,r,direction,cp.returncode))
    loads=set()
    for line in cp.stderr.splitlines():
        if 'WARNING in native method' in line or 'WARNING: JNI' in line:
            raise RuntimeError(line)
        if not ('libq_periapt_ffi' in line or 'libqperiapt_jni' in line):
            continue
        if DARWIN and '> ' in line:
            loads.add(Path(line.split('> ',1)[1]).resolve())
        if not DARWIN and 'calling init: ' in line:
            loads.add(Path(line.split('calling init: ',1)[1].strip()).resolve())
    expected={d/FFI} if lang=='c' else {d/FFI,d/JNI}
    assert loads==expected,(loads,expected)
    ffi=(d/FFI).relative_to(root).as_posix()
    jni=(d/JNI).relative_to(root).as_posix() if lang=='jni' else ''
    loaded=[ffi,jni,inputs[ffi],inputs[jni] if jni else '']
    if direction=='check':
        assert cp.stdout.strip()==('C_PEER_PASS' if lang=='c' else 'JVM_PEER_PASS'),cp.stdout[:400]
        return loaded,None
    samples=list(csv.reader(cp.stdout.splitlines()))
    assert len(samples)==len(CASES)
    for sample,(kind,length,repeats) in zip(samples,CASES):
        assert len(sample)==4 and sample[:3]==[kind,str(length),str(repeats)] and int(sample[3])>0
    return loaded,samples


def check(root):
    out=root/'results'
    before=fingerprint(root)
    (out/'inputs.csv').write_text(before)
    inputs=manifest(out)
    with (out/'checks.csv').open('x',newline='') as f:
        w=writer(f)
        w.writerow(['provider','language','role',*LOADS,'status'])
        for p in providers(out):
            for lang in LANGS:
                for r in ROLES:
                    loaded,_=launch(root,inputs,p,lang,r,'check')
                    w.writerow([p,lang,r,*loaded,'pass'])
    assert before==fingerprint(root)
    print('PASS per-binary C/JNI context, recipient rotation, freshness and disposal checks')


def measure(root,blocks):
    out=root/'results'
    inputs=manifest(out)
    before=(out/'inputs.csv').read_bytes()
    assert fingerprint(root).encode()==before
    assert blocks >= 4 and blocks%4==0
    with (out/'blocks').open('x') as marker: marker.write(str(blocks)+'\n')
    with (out/'loads.csv').open('x',newline='') as loads,(out/'samples.csv').open('x',newline='') as measurements:
        w,log=writer(measurements),writer(loads)
        w.writerow(KEYS+SAMPLE)
        log.writerow(KEYS+LOADS)
        prior=-1
        for step in sequence(providers(out),blocks):
            b,p,lang,_,r,direction=step
            if b!=prior:
                print('block',b+1,'of',blocks,flush=True)
                prior=b
            loaded,samples=launch(root,inputs,p,lang,r,direction)
            log.writerow([*step,*loaded])
            for sample in samples:
                w.writerow([*step,*sample])
            loads.flush()
            measurements.flush()
    assert fingerprint(root).encode()==before
    print('PASS metered processes and input digests')


def replay(out):
    inputs=manifest(out)
    names=providers(out)
    blocks=int((out/'blocks').read_text())
    values={}
    def verify_load(row,p,lang,r):
        ffi,jni,a,b=row
        prefix=p+'/'+r+'/'
        assert ffi in (prefix+'libq_periapt_ffi.2.dylib',prefix+'libq_periapt_ffi.so.2') and a==inputs[ffi]
        if lang=='jni':
            assert jni in (prefix+'libqperiapt_jni_abi2.dylib',prefix+'libqperiapt_jni_abi2.so') and b==inputs[jni]
        else:
            assert not jni and not b
    with (out/'checks.csv').open() as f:
        ck=csv.reader(f)
        assert next(ck)==['provider','language','role',*LOADS,'status']
        for p in names:
            for lang in LANGS:
                for r in ROLES:
                    receipt=next(ck)
                    assert receipt[:3]==[p,lang,r] and receipt[-1]=='pass'
                    verify_load(receipt[3:-1],p,lang,r)
        assert next(ck,None) is None
    with (out/'loads.csv').open() as fp,(out/'samples.csv').open() as f:
        rd,ld=csv.reader(f),csv.reader(fp)
        assert next(rd)==KEYS+SAMPLE and next(ld)==KEYS+LOADS
        for step in sequence(names,blocks):
            b,p,lang,_,r,_=step
            receipt=next(ld)
            tag=list(map(str,step))
            assert receipt[:6]==tag
            verify_load(receipt[6:],p,lang,r)
            for kind,n,repeats in CASES:
                row=next(rd)
                assert row[:-1]==tag+[kind,str(n),str(repeats)] and int(row[-1])>0
                values.setdefault((p,lang,r,kind,n,b),[]).append(int(row[-1])/repeats/n/1000)
        assert next(rd,None) is None and next(ld,None) is None
    assert all(len(x)==2 for x in values.values())
    w=writer(sys.stdout)
    w.writerow(['provider','language','reference','candidate','case','messages','reference_us','candidate_us',
                'paired_time_saved_pct','lo95','hi95','wins','blocks'])
    rng=random.Random(316)
    draws=[rng.choices(range(blocks),k=blocks) for _ in range(10000)]
    for p in names:
        for lang in LANGS:
            for i,base in enumerate(ROLES):
                for candidate in ROLES[i+1:]:
                    for kind,n,_ in CASES:
                        a,z=[[statistics.mean(values[p,lang,arm,kind,n,b]) for b in range(blocks)] for arm in (base,candidate)]
                        diffs=[100*(1-y/x) for x,y in zip(a,z)]
                        boot=sorted(statistics.median(diffs[i] for i in draw) for draw in draws)
                        w.writerow([p,lang,base,candidate,kind,n,*[round(x,5) for x in
                                    (statistics.median(a),statistics.median(z),statistics.median(diffs),boot[250],boot[9749])],
                                    sum(x>0 for x in diffs),blocks])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Keep assertions enabled')
    action,folder,*args=sys.argv[1:]
    path=Path(folder).resolve()
    if action=='check' and not args:
        check(path)
    elif action=='run' and len(args)==1:
        measure(path,int(args[0]))
    elif action=='replay' and not args:
        replay(path)
    else:
        raise SystemExit('usage: measure.py check BUILD | run BUILD BLOCKS | replay BUILD/results')
