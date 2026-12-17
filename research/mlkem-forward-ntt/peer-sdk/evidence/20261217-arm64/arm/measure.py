"""Check two single-use portable ML-KEM-768 candidates against the baseline."""
from pathlib import Path
from hashlib import sha256, shake_256
import json
import platform
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
cc = sys.argv[2]
mode = sys.argv[4]
if mode not in ("neon","sha3") or sys.byteorder!="little" or platform.machine() not in ("aarch64","arm64"):
    raise ValueError("little-endian ARM64 required")
sha3 = mode=="sha3"
layout = sys.argv[3]
if cc not in ("clang", "gcc") or layout not in ("AB", "BA"):
    raise ValueError("compiler or layout")
lib = root / "crates/q-periapt-mlkem-native-sys"
vendor = lib / "vendor/mlkem-native"
src = lib / "src"
def pinned(p, digest):
    b = p.read_bytes()
    if sha256(b).hexdigest() != digest:
        raise ValueError(p)
    return b.decode()
scu=pinned(vendor/"mlkem_native.c","82b19210ff7f9cf6695657df4522f7fc572e45ac170e2069b344aebf70186d8e")
base=pinned(here/"control.h","643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361")
anchor = '#include "src/poly_k.c"'
if scu.count(anchor)!=1: raise ValueError("SCU")
tail=base[base.index("static int qpn_portable_one_shot"):]
import runpy
gen=runpy.run_path(str(here/"generate.py"))
addon='\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "control.h"\n'
addon+=gen["collect"]()+"\nstatic void qpm2_permute(uint64_t a[25][2]);\n"
for width in ([2,4] if layout=="AB" else [4,2]):
    addon+=gen["header"](width,sha3)
    addon+=tail.replace("qpn_portable_one_shot",f"qpm{width}_enc").replace("qpn_public_matrix",f"qpm{width}_matrix")
addon+='#define QPM_TEST(x) do { if (!(x)) return 1; } while (0)\n#include "check.h"\n#undef QPM_TEST\n#endif'
cases = json.loads((root/"crates/q-periapt-backends/vectors/acvp-ml-kem-768.json").read_bytes())["encap"]
if len(cases)!=25:
    raise ValueError("case count")
data=bytearray()
for i,c in enumerate(cases):
    for k in ("ek","m","c","k"):
        data.extend(bytes.fromhex(c[k]))
    data.extend(shake_256(f"SDK-public-{i}".encode()).digest(32*512))
print("HOST",platform.system(),platform.machine(),layout,cc,flush=True)
subprocess.run([cc,"--version"],check=True)
with tempfile.TemporaryDirectory() as temp:
    out=Path(temp)
    print("MODE",mode,"source",sha256(addon.encode()).hexdigest(),flush=True)
    (out/"mlkem_native.c").write_text(scu.replace(anchor,anchor+addon))
    cmd=[cc,"-march=armv8.2-a+sha3" if sha3 else "-march=armv8-a","-std=c99","-pedantic-errors","-Wall","-Wextra","-Werror","-Wconversion","-Wsign-conversion",
         "-Wshadow","-Wpointer-arith","-Wmissing-prototypes","-Wstrict-prototypes","-Wundef","-I.",
         "-I"+str(here),"-I"+str(src),"-I"+str(vendor),str(here/"driver.c"),"-o","bench"]
    for flags in (["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O3"]):
        subprocess.run(cmd+flags,cwd=out,check=True)
        print("BUILD",*flags,sha256((out/"bench").read_bytes()).hexdigest(),flush=True)
        subprocess.run([str(out/"bench")]+(["time"] if flags==["-O3"] else []),input=data,cwd=out,check=True)
