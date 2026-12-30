# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Same C ABI client on Windows and Linux. Never install the experimental libraries."""
from pathlib import Path
import base64, hashlib, json, os, platform, shutil, subprocess, sys, zlib

ROOT=Path.cwd()
LAB=Path(__file__).resolve().parent
OUT=ROOT/'receipts'
TMP=Path(os.environ['RUNNER_TEMP'])/'reg60'
HEAD='611f16a38999bbe2919ba2173b0289559af9ecba'
TARGET=TMP/'build'
WINDOWS=os.name=='nt'
PY=[sys.executable,'-IB']
def git(repo,*args):
    return subprocess.check_output(['git','-C',repo,*args],text=True).strip()
def run(repo,*args,env=None):
    subprocess.run(args,cwd=repo,env=env,check=True)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def log_tables(folder):
    for f in sorted(folder.iterdir()):
        if f.suffix not in ('.json','.csv'):continue
        label=folder.name+'/'+f.name
        print('FILE_START',label,digest(f))
        enc=base64.b64encode(zlib.compress(f.read_bytes(),9)).decode('ascii')
        for i in range(0,len(enc),1200):print('FILE_CHUNK',label,i,enc[i:i+1200])
def build(role):
    ref=HEAD
    r=TMP/role
    run(ROOT,'git','worktree','add','--quiet','--detach',r,ref)
    assert git(r,'rev-parse','HEAD')==ref
    if role!='base':
        run(r,'git','apply','--index',LAB/(role+'.patch'))
    tree=git(r,'write-tree')
    assert tree==trees[role], (role,tree)
    print('SOURCE',role,tree,flush=True)
    dest=TARGET
    env=dict(os.environ,CARGO_TARGET_DIR=str(dest),QPERIAPT_PYTHON=sys.executable)
    if role!='base':
        run(r,'cargo','clean','--release','-p','q-periapt-ffi','-p','q-periapt-sdk',env=env)
    run(r,'cargo','fmt','--check','-p','q-periapt-ffi','-p','q-periapt-sdk',env=env)
    flags=[] if WINDOWS else ['--','-C','link-arg=-Wl,-soname,libq_periapt_ffi.so.2']
    run(r,'cargo','rustc','--locked','--release','-p','q-periapt-ffi','--crate-type','cdylib',*flags,env=env)
    name='q_periapt_ffi_abi2.dll' if WINDOWS else 'libq_periapt_ffi_abi2.so'
    lib=r/('q_periapt_ffi_abi2.dll' if WINDOWS else 'libq_periapt_ffi.so.2')
    shutil.copyfile(dest/'release'/name,lib)
    print('LIB',role,lib.stat().st_size,digest(lib),flush=True)
    if role not in ('prior','base'):
        run(r,'cargo','test','--locked','--release','-p','q-periapt-ffi','--lib',env=env)
        run(r,'cargo','clippy','--locked','--release','-p','q-periapt-ffi','--all-targets','--','-D','warnings',env=env)
    if role=='candidate':
        run(r,'cargo','test','--locked','--release','-p','q-periapt-sdk','--lib',env=env)
        run(r,'cargo','clippy','--locked','--release','-p','q-periapt-sdk','--lib','--','-D','warnings',env=env)
    if role not in ('prior','base'):
        binaries=[p for p in (dest/'release/deps').glob('q_periapt_ffi_abi2-*') if p.is_file() and os.access(p,os.X_OK) and p.suffix==('.exe' if WINDOWS else '')]
        assert len(binaries)==1,binaries
        for _ in range(50):
            stamp=subprocess.check_output([binaries[0],'local_leases'],cwd=r,text=True)
            assert '0 failed' in stamp and 'test result: ok.' in stamp and '0 passed;' not in stamp,stamp
        print('Repeated local lease tests 50 times',role,flush=True)
    if not WINDOWS:
        dis=subprocess.check_output(['objdump','-d','--disassemble=q_periapt_sdk_key_public',lib],text=True)
        (OUT/(role+'-public.txt')).write_text(dis)
        if role=='candidate' and platform.machine()=='aarch64':
            full=subprocess.check_output(['objdump','-Cd',lib],text=True)
            for func in full.split('\n\n'):
                if '::public_lse' in func[:170] or '<q_periapt_sdk_key_public>:' in func[:170]:
                    print('LSE body:',func[:4600])
                    print('LSE ops:',[ln.strip() for ln in func.splitlines() if any(x in ln for x in ('casal','casa','ldadd','__aarch64_'))][:15])
        print('READ-OP',role,[ln.strip() for ln in dis.splitlines() if any(k in ln for k in ('lock ', 'casal','ldadd','aarch64_cas','ldaxr','stlxr'))][:12])
    assert not git(r,'diff','--name-only')
    return lib
def compare(name,roles,blocks):
    print('MEASURE',name,roles,flush=True)
    source = LAB/'extended' if name=='extended' else LAB
    args=[s for role in roles for s in ['--lib',f'{role}={libs[role]}']]
    assert len(set(digest(libs[role]) for role in roles))==len(roles)
    run(ROOT,*PY,source/'run.py','--repo',TMP/'base',*args,'--blocks',str(blocks),'--out',OUT/name)
    run(ROOT,*PY,source/'check_tables.py',OUT/name)
if __name__=='__main__':
    assert __debug__ and git(ROOT,'rev-parse','HEAD^')==HEAD
    assert not git(ROOT,'diff','--name-only','HEAD^','HEAD','--','crates','artifact','bindings','Cargo.toml','Cargo.lock')
    print('HOST',platform.platform(),platform.processor(),os.cpu_count(),flush=True)
    trees=json.loads((LAB/'trees.json').read_text())
    OUT.mkdir()
    TMP.mkdir()
    roles=('base', 'prior', 'candidate')
    libs={r:build(r) for r in roles}
    order=('prior','base','candidate')
    compare('primary',order,24)
    compare('extended',order,12)
    if os.environ.get('RUN_SINGLE')!='yes':
        sys.exit(0)
    args=[s for role in order for s in ['--repo',f'{role}={TMP/role}']]
    run(ROOT,*PY,LAB/'serial.py','measure',*args,'--cache',TARGET,'--blocks','12','--out',OUT/'single')
    log_tables(OUT/'single')
