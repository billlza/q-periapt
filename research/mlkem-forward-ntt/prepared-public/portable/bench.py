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
    flags.extend(["-I"+str(HERE), "-std=c99","-Wconversion","-Wsign-conversion"])
    modes = {"portable": ("mlkem_bridge_portable.c", [], [])}
    for name, config in {
        "serial": '#define MLK_CONFIG_SERIAL_FIPS202_ONLY\n',
        "paired": '#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202\n#define MLK_CONFIG_FIPS202_BACKEND_FILE "keccak_pair.h"\n',
    }.items():
        (out/(name+".h")).write_text('#include "mlkem_config.h"\n'+config)
        source = out/(name+".c")
        source.write_text('#define QPN_MLKEM_BUILD_PORTABLE\n#define MLK_CONFIG_FILE "'+name+'.h"\n#include "mlkem_bridge.c"\n')
        modes[name] = (source, [], [])
    return flags,src,modes


if __name__ == "__main__":
    root=Path(sys.argv[1]).resolve()
    dest=Path(sys.argv[2]).resolve()
    dest.mkdir()
    flags,src,modes=variants(root,dest/"c")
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
