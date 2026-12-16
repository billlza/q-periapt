"""Compile the production hybrid library and a private Arm owner in separate link units."""
from pathlib import Path
import json
import os
import platform
import subprocess as sp
import sys
import tempfile
from hashlib import sha256

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from run import prepare
sys.path.insert(0, str(HERE))
from hybrid import run


def build(root, out):
    if (platform.system(),platform.machine()) != ("Darwin","arm64"):
        raise ValueError("This comparison requires native Apple Silicon")
    flags, src, modes = prepare(root, out)
    template = (HERE.parent/"prepared.h").read_text()
    if template.count('#include "measure.h"') != 1:
        raise ValueError("unexpected owner header")
    (out/"prepared.h").write_text(template.replace('#include "measure.h"', '#include "opaque.h"'))
    wrapper, arch, units = modes["arm"]
    objects = []
    for i, (unit, extra) in enumerate([*units, (wrapper, [])]):
        obj = out/f"arm-{i}.o"
        sp.run([*flags, *arch, "-O3", *extra, "-c", str(src/unit), "-o", str(obj)], cwd=out, check=True)
        objects.append(str(obj))
    owner = str(out/"owner.dylib")
    exports = ["-Wl,-exported_symbol,_qp_"+s+"_768" for s in ("create","encap","drop")]
    sp.run(["clang","-dynamiclib",*objects,*exports,"-o",owner],check=True)
    tool = "+1.98.1"
    metadata = {"lock":sha256((root/"Cargo.lock").read_bytes()).hexdigest(),
                "rustc":sp.check_output(["rustc",tool,"-vV"],text=True),
                "github_sha":os.environ.get("GITHUB_SHA")}
    (out/"rust.json").write_text(json.dumps(metadata, indent=2)+"\n")
    with tempfile.TemporaryDirectory() as d:
        sp.run(["cargo",tool,"build","--release","--locked","-p","q-periapt-backends",
                "-p","q-periapt-kem","--target-dir",d],cwd=root,check=True)
        lib = Path(d)/"release"
        core, = (lib/"deps").glob("libq_periapt_core-*.rlib")
        sp.run(["rustc",tool,"--edition=2021","--crate-name","hybrid","-D","warnings",
                "-C","opt-level=3","-C","lto=thin","-C","codegen-units=1","-C","overflow-checks=yes",
                "-L",f"dependency={lib}/deps","--extern",f"q_periapt_kem={lib}/libq_periapt_kem.rlib",
                "--extern",f"q_periapt_core={core}","--extern",f"q_periapt_backends={lib}/libq_periapt_backends.rlib",
                "-C","link-arg="+owner,str(HERE/"hybrid.rs.txt"),"-o",str(out/"bench")],check=True)
    run(root,out)
    (out/"SHA256SUMS").write_text("".join(sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n"
        for p in sorted(out.iterdir()) if p.is_file()))


if __name__=="__main__":
    build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
