from pathlib import Path
import hashlib,json,re,sys,zipfile
s=Path(__file__).resolve().parent
receipt=Path(sys.argv[1]);physical_hash=sys.argv[2].lower();source=Path(sys.argv[3])
def sha(b):return hashlib.sha256(b).hexdigest()
def require(condition,message):
    if not condition:raise ValueError(message)
require(sha(receipt.read_bytes())==physical_hash,'Windows console digest disagrees with the received archive')
with zipfile.ZipFile(source) as inputs:manifest=inputs.read('inputs.json')
subjects=json.loads(manifest)['subjects']
with zipfile.ZipFile(receipt) as z:
    require(z.testzip() is None,'corrupt returned ZIP')
    names={i.filename.replace('\\','/'):i for i in z.infolist() if not i.is_dir()}
    expect={'RESULT.json'}|{v['label']+'/'+f for v in subjects for f in ('stdout.log','stderr.log','inventory.txt')}
    require(len(names)==len([i for i in z.infolist() if not i.is_dir()]) and set(names)==expect,'unexpected physical receipt files')
    result=json.loads(z.read(names['RESULT.json']))
    require(result['host']=='BILL' and result['arch']=='AMD64' and result['filesystem']=='NTFS' and result['elevated'] is False and result['manifest_sha256']==sha(manifest),'bound ordinary physical Windows environment')
    require(result['passed'] is True and len(result['subjects'])==len(subjects),'reported physical suite or cleanup failure')
    summaries={}
    for expected,row in zip(subjects,result['subjects'],strict=True):
        label=expected['label'];registered=set(expected['names']);n=len(registered)
        sources=(row['label'],row['source'],row['parent'],row['binary_sha256'])
        require(sources==(label,expected['source'],expected['parent'],expected['exe_sha256']),'compiled Windows source '+label)
        require(row['pass'] and not row['timeout'] and row['exit']==0 and row['names']==row['passed']==n and row['seconds']>0 and row['cleanup']=='removed','all original cases ran and resources were released '+label)
        streams={}
        for member,key in [('stdout.log','stdout_sha256'),('stderr.log','stderr_sha256'),('inventory.txt','inventory_sha256')]:
            data=z.read(names[label+'/'+member]);require(sha(data)==row[key],'physical byte digest '+member)
            streams[member]=data.decode('utf-8-sig',errors='replace').replace('\r','')
        listed=re.findall(r'^(.+): test$',streams['inventory.txt'],re.M)
        passed=re.findall(r'^test (\S+) \.\.\. ok$',streams['stdout.log'],re.M)
        require(len(listed)==len(passed)==n and set(listed)==set(passed)==registered,'independent case-by-case replay '+label)
        clock=re.findall(r'^test result: ok\. '+str(n)+r' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in ([\d.]+)s$',streams['stdout.log'],re.M)
        require(len(clock)==1 and float(clock[0])>0,'unfiltered Rust result '+label)
        summaries[label]=dict(source=row['source'],parent=row['parent'],tests=n,passed=n,failed=0,ignored=0,filtered=0,library_seconds=float(clock[0]),seconds=row['seconds'],exe_sha256=row['binary_sha256'],stdout_sha256=row['stdout_sha256'],github_job=expected['job'],github_run=expected['run'])
out=dict(receipt_sha256=physical_hash,package_sha256=sha(source.read_bytes()),host=result['host'],architecture=result['arch'],ntfs=result['filesystem'],elevated=result['elevated'],windows=result['os'],pwsh=result['pwsh'],started=result['started'],completed=result['completed'],subjects=summaries)

print(json.dumps(out,sort_keys=True))