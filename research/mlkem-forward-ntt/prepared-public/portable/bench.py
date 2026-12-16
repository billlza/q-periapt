"""Time unmodified, serial and paired C against the same RustCrypto build."""
from pathlib import Path
import os
import subprocess
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import run
import compare


def variants(root, out):
    flags, src, _ = run.prepare(root, out)
    flags.extend(["-I"+str(HERE), "-std=c11","-Wconversion","-Wsign-conversion"])
    modes = {"portable": ("mlkem_bridge_portable.c", [], [])}
    arithmetic = '#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH\n#define MLK_CONFIG_ARITH_BACKEND_FILE "canonical.h"\n'
    serial = '#define MLK_CONFIG_SERIAL_FIPS202_ONLY\n'
    paired = '#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202\n#define MLK_CONFIG_FIPS202_BACKEND_FILE "keccak_pair.h"\n'
    direct = '#define QP_DIRECT_PACK\n#include "direct.h"\n'
    for name, config in {
        "reduced": arithmetic, "serial_reduce": arithmetic+serial, "paired_reduce": arithmetic+paired,
        "direct": direct, "serial_direct": direct+serial, "paired_direct": direct+paired
    }.items():
        (out/("cfg_"+name+".h")).write_text('#include "mlkem_config.h"\n'+config)
        source = out/(name+".c")
        source.write_text('#define QPN_MLKEM_BUILD_PORTABLE\n#define MLK_CONFIG_FILE "cfg_'+name+'.h"\n#include "mlkem_bridge.c"\n')
        modes[name] = (source, [], [])
    return flags,src,modes


if __name__ == "__main__":
    root=Path(sys.argv[1]).resolve()
    dest=Path(sys.argv[2]).resolve()
    dest.mkdir()
    flags,src,modes=variants(root,dest/"c")
    w = dest/"c"
    # Compile the exact C operator inside the ML-KEM single compilation unit.
    # This driver needs the opaque API instead of the timing header.
    template = (HERE.parent/"prepared.h").read_text()
    (w/"prepared.h").write_text(template.replace('#include "measure.h"', '#include "opaque.h"'))
    subprocess.run(flags+["-O3","-fsanitize=undefined","-fno-sanitize-recover=all",
                   str(HERE/"exhaustive.c"),"-o","exhaustive"],cwd=w,check=True)
    subprocess.run([str(w/"exhaustive")],cwd=w,check=True)
    (w/"prepared.h").unlink()
    for name,(wrapper,_,_) in modes.items():
        w = dest/"c"
        exe = w/name
        cmd = flags+["-O2","-fsanitize=undefined","-fno-sanitize-recover=all",
                     '-DWRAPPER="'+str(wrapper)+'"',str(HERE.parent/"runner.c"),"-o",str(exe)]
        subprocess.run(cmd,cwd=w,check=True)
        with (w/(name+".csv")).open("xb") as stream:
            subprocess.run([str(exe),"203040"],input=run.inputs(root,203040),stdout=stream,check=True)
        run.summarize(w/(name+".csv"))
    os.environ["RUSTFLAGS"]="-C target-cpu=native"
    os.environ["CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS"]="false"
    compare.main(root,dest/"comparison", variants)
