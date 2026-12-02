from pathlib import Path
import hashlib,json,os,stat,subprocess,sys,tomllib
base=Path.cwd();root=Path(sys.argv[1]);job=sys.argv[2];image=Path(sys.argv[3])
inputs=json.loads((root/"INPUTS.json").read_bytes());h=lambda b:hashlib.sha256(b).hexdigest()
versions=("0.2.0","0.2.1");bins={v:root/("qperiapt-"+v) for v in versions};assert all(h(p.read_bytes())==inputs["arms"][v]["binary"] for v,p in bins.items())
native={v:subprocess.run([p,"--version"],capture_output=True)for v,p in bins.items()}
if all(x.returncode==0 for x in native.values()):
 def execute(args):return subprocess.run(args,cwd=base,capture_output=True,timeout=25)
 environment="school host userspace"
else:
 assert all(z.returncode==0 or b"GLIBC_" in z.stderr for z in native.values()),[z.stderr[:420]for z in native.values()]
 def execute(args):
  return subprocess.run(["singularity","exec","--cleanenv","--contain","--bind",str(root)+":"+str(root)+":ro,"+str(base)+":"+str(base)+":rw","--pwd",base,image,*args],cwd=base,capture_output=True,timeout=60)
 environment="digest-pinned Ubuntu 24.04 on school node"
raw="version = 3\n[[package]]\nname = \"audit-fixture\"\nversion = \"0.1.0\"\n";sentinel=b"Prior complete report.\n";reports={}
for v in versions:
 binary=bins[v];area=base/v;area.mkdir();version=execute([binary,"--version"]);assert version.stdout.strip()==("qperiapt "+v).encode()
 rec={}
 for case,data in (("spaced",raw),("compact",raw.replace(" = ","=")),("extra",raw.replace(" = ","   =   ")),("missing-version",raw.rsplit("version =",1)[0]),("malformed",raw.replace('"audit-fixture"','"audit-fixture'))):
  lock=area/(case+".lock");lock.write_text(data);out=area/(case+".json");out.write_bytes(sentinel)
  p=execute([binary,"sbom","--lock",lock,"--out",out]);kept=out.read_bytes()==sentinel
  comps=None if kept else [(z["name"],z["version"]) for z in json.loads(out.read_bytes())["components"]]
  if case in {"spaced","compact","extra"}:
   assert tomllib.loads(data)==tomllib.loads(raw) and p.returncode==0
   assert comps==([("audit-fixture","0.1.0")] if v=="0.2.1" or case=="spaced" else [])
  elif v=="0.2.1":assert kept and p.returncode!=0
  else:assert p.returncode==0 and not kept
  rec[case]={"exit":p.returncode,"prior_preserved":kept,"components":comps}
 missing=area/"nonexistent";plain=execute([binary,"scan",missing]);js=execute([binary,"scan",missing,"--json"]);body=json.loads(js.stdout)
 assert plain.returncode==js.returncode==1 and body["complete"] is False and body["error_count"]==1
 assert (b"no legacy" in plain.stdout.lower())==(v=="0.2.0")
 rec["partial_scan"]={"exit":plain.returncode,"json_complete":body["complete"],"text_claimed_clean":b"no legacy" in plain.stdout.lower()}
 target=area/"prior";target.write_bytes(sentinel);target.chmod(0o640);link=area/"link";link.symlink_to(target.name)
 failed=execute(["/bin/bash","-c",'trap "" XFSZ; ulimit -f 1; exec "$@"',"file-size-test",binary,"cbom","--out",link]);assert failed.returncode!=0
 preserved=target.read_bytes()==sentinel;ok=execute([binary,"cbom","--out",link])
 assert ok.returncode==0 and json.loads(target.read_bytes()) and link.is_symlink() and stat.S_IMODE(target.stat().st_mode)==0o640
 if v=="0.2.1":assert preserved
 rec["truncated_write"]={"exit":failed.returncode,"prior_preserved":preserved,"retry_exit":ok.returncode,"symlink_and_mode_preserved":True}
 reports[v]=rec
result={"source":inputs["source"],"job":job,"source_inputs":inputs,"node":os.uname().nodename.split(".")[0],"host_glibc":subprocess.check_output(["getconf","GNU_LIBC_VERSION"],text=True).strip(),
        "executed_userspace":environment,"executed_glibc":execute(["getconf","GNU_LIBC_VERSION"]).stdout.decode().strip(),"native_version_probe":{v:{"exit":p.returncode,"diagnostic":p.stderr.decode()[:250]}for v,p in native.items()},"results":reports}
with(root/("RESULT-"+job+".json")).open("x")as out:json.dump(result,out,indent=2,sort_keys=True)
