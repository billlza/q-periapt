#!/usr/bin/env python3
"""Build unchanged 358b production sources with two explicitly archived harnesses."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

ROOT=Path(__file__).resolve().parent
def need(ok,message):
    if not ok:raise ValueError(message)
def digest(data):return hashlib.sha256(data).hexdigest()
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--work-dir',type=Path,required=True);args=parser.parse_args()
    work=args.work_dir.resolve()
    spec=importlib.util.spec_from_file_location('retained_source_preparer',ROOT.parent/'latency/prepare_sources.py')
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old);source=old.prepare(work)
    inventory=json.loads((ROOT/'sources/additional-native-test-inventory.json').read_text())
    need(inventory['commit']=='358b921ab3469ce49f166633fc9a762ff6ed7e3d','source commit')
    expected={item['path']:item for item in inventory['files']}
    with tarfile.open(ROOT/'sources/upstream-native-tests.tar.gz') as archive:
        need({entry.name for entry in archive.getmembers()}==set(expected),'additional source inventory')
        for entry in archive.getmembers():
            need(entry.isfile() and not entry.name.startswith('/') and '..' not in Path(entry.name).parts,'source member')
            data=archive.extractfile(entry).read();item=expected[entry.name]
            need(digest(data)==item['sha256'],'source SHA-256 '+entry.name)
            need(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==item['sha'],'source Git blob '+entry.name)
            target=source/entry.name;need(not target.exists(),'additional source overwrites pinned production member')
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
    derivative=json.loads((ROOT/'sources/test-derivative.json').read_text())
    test=source/derivative['path'];before=test.read_bytes();driver=(ROOT/'harness/parameter_sweep.rs').read_bytes()
    need(digest(before)==derivative['before_sha256'],'original test source')
    need(digest(driver)==derivative['added_driver_sha256'],'sweep harness')
    after=before+b'\n\nmod experiment_completion {\n'+driver+b'\n}\n'
    need(digest(after)==derivative['after_sha256'],'test-only source derivative');test.write_bytes(after)
    shutil.copyfile(ROOT/'harness/delivery_main.rs',work/'protocol-driver/src/main.rs')
    shutil.copyfile(ROOT/'harness/delivery_fixture.rs',work/'protocol-driver/src/fixture.rs')
    cargo=shutil.which('cargo');need(cargo is not None,'cargo missing')
    need(subprocess.check_output([cargo,'--version'],text=True).startswith('cargo 1.98.1 '),'requires Cargo 1.98.1')
    need(subprocess.check_output(['rustc','--version'],text=True).startswith('rustc 1.98.1 '),'requires Rust 1.98.1')
    for key in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','CC','CFLAGS','AR','CARGO_PROFILE_RELEASE_OPT_LEVEL','CARGO_PROFILE_RELEASE_LTO','CARGO_PROFILE_RELEASE_CODEGEN_UNITS'):
        need(not os.environ.get(key),'unset compiler override '+key)
    env=os.environ.copy();env['CARGO_TARGET_DIR']=str(work/'target')
    commands=[('delivery',[cargo,'build','--locked','--release','--manifest-path',str(work/'protocol-driver/Cargo.toml')]),
        ('sweep',[cargo,'test','--locked','--release','--no-run','--lib','--manifest-path',str(source/'research/continuity-identity-candidate/Cargo.toml')])]
    for name,command in commands:
        with (work/(name+'-build.log')).open('w') as log:subprocess.run(command,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    print('Builds completed under '+str(work/'target'))
if __name__=='__main__':main()
