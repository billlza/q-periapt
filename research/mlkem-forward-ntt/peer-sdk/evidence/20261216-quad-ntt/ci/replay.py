"""Replay the captured apt-get transcript in the real decision logic with a local stub."""
from pathlib import Path
from hashlib import sha256
import subprocess, tempfile, os, sys, json
here=Path(__file__).resolve().parent
src=Path(sys.argv[1])
if sha256(src.read_bytes()).hexdigest()!="a78d38da7e232ab76e76cd7ca2476ea52614b2e3e4bb656ddc94aa102ca84cd8":
    raise ValueError("expected ci_apt.sh from 105697bc")
with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    test=base/"ci_apt.sh"
    test.write_bytes(src.read_bytes())
    subprocess.run(["git","apply","--reverse","-p2",str(here/"apt.patch"),"--include=ci_apt.sh"],cwd=base,check=True)
    original=(here/"original.txt").read_text().splitlines()
    failure="\n".join(row for row in original if row.startswith(("Err:", "  Temporary failure","E:")))+"\n"
    results=[]
    for name,path in [("before",test),("after",src)]:
        code=path.read_text()
        start=code.index("  sudo -n /usr/bin/timeout")
        child=code.index("/bin/bash -c",start)
        code=(code[:start]+"  "+code[child:]).replace("/usr/bin/apt-get",'"$apt_workspace/stub"').replace("sleep 5",":")
        if "sudo" in code.split("install_packages() {")[1].split("main() {")[0] or "/usr/bin/apt-get" in code:
            raise ValueError("unexpected invocation")
        program=base/(name+".sh")
        program.write_text(code)
        for case in ("transient","persistent","mixed"):
            d=base/(name+"-"+case)
            d.mkdir()
            (d/"diagnostic").write_text(failure+("E: Invalid signature\n" if case=="mixed" else ""))
            stub=d/"stub"
            stub.write_text("""#!/bin/bash
set -eu
if [[ "$*" == *" install --yes "* ]]; then echo install >>trace; exit 0; fi
echo update >>trace
if [[ "$*" == *"/refreshed-lists"* && "$CASE" != persistent ]]; then exit 0; fi
cat diagnostic >&2
exit 100
""")
            stub.chmod(0o700)
            r=subprocess.run(["bash","-c",'source "$1"; write_sources "$2" ubuntu noble amd64 primary; install_packages "$2" 360 0 libssl-dev pkg-config',
                              "replay",str(program),str(d)],cwd=d,timeout=10,capture_output=True,env={**os.environ,"CASE":case})
            trace=(d/"trace").read_text().splitlines()
            expected=["update"]
            if name=="after" and case!="mixed": expected.append("update")
            if name=="after" and case=="transient": expected.append("install")
            if trace!=expected or r.returncode!=(0 if trace[-1]=="install" else 100):
                raise ValueError((trace,r.returncode,r.stderr))
            results.append(dict(version=name,case=case,commands=trace,exit=r.returncode))
print(json.dumps(results,indent=2))
