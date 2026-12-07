"""Build a Release test executable from the registered candidate and original test body."""
from pathlib import Path
import hashlib,json,os,shutil,subprocess,sys
root=Path.cwd();area=root/'target'/'windows-witness-receipt';area.mkdir(parents=True,exist_ok=True)
kind=sys.argv[1]
source='60c9cc999f6070e77cebd6011e89d1eee3174607'
def git(*a):return subprocess.check_output(['git',*a],text=True).strip()
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def cargo(args,log):
    with log.open('wb') as output:
        result=subprocess.run(['cargo','+1.98.1',*args,'--message-format=json'],stdout=output)
    rows=[json.loads(l) for l in log.read_text(encoding='utf-8').splitlines()]
    if result.returncode:
        for row in rows:
            if row['reason']=='compiler-message':
                print(row['message']['rendered'],file=sys.stderr)
        result.check_returncode()
    return rows
def binary(rows,target,test):
    paths=[Path(r['executable']) for r in rows if r.get('executable') and r['target']['name']==target and r['profile']['test']==test]
    if len(paths)!=1:raise ValueError((target,paths))
    f=paths[0];data=f.read_bytes();off=int.from_bytes(data[60:64],'little')
    if data[:2]!=b'MZ' or data[off:off+6]!=b'PE\0\0\x64\x86':raise ValueError('expected Windows x86-64 PE')
    return f
def copy(f,n):shutil.copyfile(f,area/n);return digest(area/n)
subprocess.run(['git','merge-base','--is-ancestor',source,'HEAD'],check=True)
subprocess.run(['git','diff','--exit-code',source,'HEAD','--','Cargo.toml','Cargo.lock','crates','services','models','research/continuity-identity-candidate','research/continuity-reference-app','artifact'],check=True)
metadata=dict(product_source=source,product_tree=git('rev-parse',source+'^{tree}'),operator=git('rev-parse','HEAD'),target='x86_64-pc-windows-msvc',rustc=subprocess.check_output(['rustc','+1.98.1','-vV'],text=True),kind=kind,files={})
if kind=='host':
    events=cargo(['test','--locked','--release','-p','q-periapt-host-store','--lib','--no-run'],root/'target/host-events.jsonl')
    metadata['files']['host.exe']=copy(binary(events,'q_periapt_host_store',True),'host.exe')
elif kind=='witness':
    mod=root/'research/continuity-reference-app/src/witness'
    original=mod/'tests.rs';text=original.read_text(encoding='utf-8')
    def exact(a,b):
        if text.count(a)!=1 or text.count(b)!=1:raise ValueError('fixture source changed')
        return text[text.index(a):text.index(b,text.index(a))]
    device=exact('struct Device {','#[path = "account_root_tests.rs"]')
    test=exact('#[test]\nfn standalone_queries_authenticate_each_attempt_without_writing_the_clean_anchor()', '#[test]\nfn trusted_enrollment_signed_advance_reopen_and_exact_retry_preserve_head()')
    probe='    let device = device(&path, pin)?;'
    if test.count(probe)!=1:raise ValueError('unrecognized case')
    test=test.replace(probe,probe+'\n    assert_eq!(device.root.public_key()?.encode(), device.trust.account.public_key);')
    header='''use q_periapt_continuity_identity_candidate as sdk;
use q_periapt_continuity_reference_app as app;
use app::{enrollment::{RootInfo,RosterSnapshot},policy_publisher,witness::{EnrollmentRequest,EnrollmentTrust,Pin,Witness}};
use std::{fs,path::{Path,PathBuf},time::Duration};
type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
fn directory()->Result<PathBuf>{
    let root=PathBuf::from(std::env::var_os("QPERIAPT_WITNESS_PRIVATE_ROOT").ok_or("private fixture root required")?);
    if !root.is_absolute() || fs::read_dir(&root)?.next().is_some(){return Err("empty private directory required".into());}
    q_periapt_host_store::filesystem::OwnedPrivateDirectory::open(&root)?;
    Ok(root)
}
fn provision(path:&Path)->Result<Witness>{Witness::provision(&path.join("host.redb"),[91;32])}
'''
    support=(mod.parent/'test_support.rs').read_text(encoding='utf-8')
    sdk_use='use crate::sdk_inputs::SdkInput;'
    if support.count(sdk_use)!=1:raise ValueError('SDK fixture import changed')
    support=support.replace(sdk_use,'use q_periapt_continuity_reference_app::sdk_inputs::SdkInput;')
    driver=mod.parents[1]/'tests'/'windows_observation_qualification.rs'
    code=header+'\nmod test_support {\n'+support+'\n}\n'+device+test
    code=code.replace('crate::native_device::clock()', 'app::native_device::clock()').replace('crate::test_support::sdk_input()', 'test_support::sdk_input()')
    with driver.open('x',encoding='utf-8',newline='\n') as f:
        f.write('#[cfg(windows)]\nmod witness { mod windows_observation_qualification {\n'+code+'\n}}\n')
    metadata['original_test_file_sha256']=digest(original);metadata['files']['windows_observation_qualification.rs']=copy(driver,driver.name)
    manifest='research/continuity-reference-app/Cargo.toml'
    events=cargo(['test','--locked','--release','--manifest-path',manifest,'--test','windows_observation_qualification','--no-run'],root/'target/reference-events.jsonl')
    metadata['files']['witness-test.exe']=copy(binary(events,'windows_observation_qualification',True),'witness-test.exe')
else:raise ValueError(kind)
for f in ('run.ps1',):metadata['files'][f]=copy(root/'research/windows-witness-observations'/f,f)
metadata['files']['windows-private-test-root.ps1']=copy(root/'artifact/windows-private-test-root.ps1','windows-private-test-root.ps1')
(area/'SOURCE.json').write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
