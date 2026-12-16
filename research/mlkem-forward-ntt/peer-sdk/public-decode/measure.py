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
base=pinned(src/"portable_one_shot.h","8a4864e24954e611a6e5106e49709fce1dd0ead0793d9965f72fc87e356555bb")
anchor = '#include "src/poly_k.c"'
if scu.count(anchor)!=1:
    raise ValueError("SCU anchor")
tail=base[base.index("static int qpn_portable_one_shot"):]
replace_from=tail.index("    int rc = mlk_kem_check_pk")
replace_to=tail.index("    qpn_public_matrix")
methods=[("qp_after_unpack","qp_scan"),("qp_fused_decode","qp_decode")]
if layout=="BA":
    methods.reverse()
addon = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "portable_one_shot.h"\n#include "decode.h"\n'
for name,decode in methods:
    addon+=tail[:replace_from].replace("qpn_portable_one_shot",name)
    addon+=f"    int rc = {decode}(&public_vector, pk);\n    if (rc != 0) return rc;\n    mlk_memcpy(rho, pk+1152, 32);\n"
    addon+=tail[replace_to:]
addon+="#endif"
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
    (out/"mlkem_native.c").write_text(scu.replace(anchor,anchor+addon))
    cmd=[cc,"-std=c99","-pedantic-errors","-Wall","-Wextra","-Werror","-Wconversion","-Wsign-conversion",
         "-Wshadow","-Wpointer-arith","-Wmissing-prototypes","-Wstrict-prototypes","-Wundef","-I.",
         "-I"+str(here),"-I"+str(src),"-I"+str(vendor),str(here/"driver.c"),"-o","bench"]
    for flags in (["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O3"]):
        subprocess.run(cmd+flags,cwd=out,check=True)
        print("BUILD",*flags,sha256((out/"bench").read_bytes()).hexdigest(),flush=True)
        subprocess.run([str(out/"bench")]+(["time"] if flags==["-O3"] else []),input=data,cwd=out,check=True)
