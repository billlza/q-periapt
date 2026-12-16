from pathlib import Path
import hashlib, json, os, subprocess, tempfile, textwrap
workflow = Path("contract/.github/workflows/forward-ntt.yml").read_text()
step = textwrap.dedent(workflow.split("sh artifact/python-run.sh - <<'PYTHON'\n")[1].split("          PYTHON")[0])
guard = textwrap.dedent(workflow.split("      - name: Require successful workers\n")[1].split("        run: |\n")[1].split("      - uses: actions/checkout")[0])
for results,ok in ((("success","success","skipped"),True),(("success","success","success"),True),(("failure","success","skipped"),False),(("success","failure","skipped"),False),(("success","success","failure"),False)):
    p=subprocess.run(["bash","-ec",guard],env=dict(os.environ,**dict(zip(["PRIMARY","LATEST","RESERVE"],results))))
    assert (p.returncode==0)==ok
    print("job status", *results, "accepted" if ok else "rejected")
for reserve,wide,alter,ok in [(False,0,None,True),(False,1,None,True),(False,-1,None,False),(True,5,None,True),(True,-1,None,False),(True,3,"stale",False),(True,3,"archive",False),(True,3,"missing",False),(True,3,"dispatch",False),(True,3,"partial",True)]:
    with tempfile.TemporaryDirectory() as t:
        for i,tag in enumerate(["ubuntu-24.04","ubuntu-latest"]+([f"ubuntu-reserve-{n}" for n in range(1,5)] if reserve else [])):
            if alter=="missing" and i==5: continue
            d=Path(t)/"batches"/f"forward-ntt-native-avx512-{tag}-1"
            d.mkdir(parents=True)
            if alter=="partial" and i==wide:
                (d/"revisions.txt").write_text("old")
                d=d.with_name(d.name[:-1]+"2")
                d.mkdir()
            target="avx512bw" if i==wide else "avx2"
            (d/"revisions.txt").write_text("old" if alter=="stale" and i==wide else "sha")
            (d/"native-features.json").write_text(json.dumps(dict(native_admitted=int(i==wide))))
            (d/f"simd-{target}-ubsan.json").write_text(json.dumps(dict(target=target,ubsan=True,complete=True)))
            (d/"dispatch").write_bytes(b"mock")
            digest=hashlib.sha256(b"mock").hexdigest()
            (d/"dispatch.sha256").write_text("other" if i==0 and alter=="dispatch" else digest)
            if i==wide:
                (d/"native.a").write_bytes(b"mock")
                for seed in (203032,203033):
                    (d/f"archive-{seed}.json").write_text(json.dumps(dict(archive_sha256="other" if alter=="archive" else digest,timing=dict(seed=seed))))
                for n in ("objects","simd-avx512bw-benchmark","paired-ubsan","paired-benchmark","ubsan","timings","sampler-ubsan","sampler-203030","sampler-203031"):
                    (d/f"{n}.json").write_text('{"fixture":true}')
        p=subprocess.run(["python3","-I","-S","-B","-c",step],env=dict(os.environ,SOURCE="sha",RESERVE="success" if reserve else "skipped"),cwd=t,capture_output=True,text=True)
        assert (p.returncode==0)==ok,(reserve,wide,alter,p.stderr)
        print("reserve",reserve,"wide",wide,alter,"accepted" if ok else "rejected")
