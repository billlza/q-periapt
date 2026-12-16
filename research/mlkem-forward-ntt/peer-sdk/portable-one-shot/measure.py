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
peer = pinned(src/"prepared_peer.h", "d386e93eefccc436b007685318550291f6b1616db3d5b5558bdbb9b261d97aad")
scu = pinned(vendor/"mlkem_native.c", "82b19210ff7f9cf6695657df4522f7fc572e45ac170e2069b344aebf70186d8e")
anchor = '#include "src/poly_k.c"'
if scu.count(anchor)!=1:
    raise ValueError("SCU")
tail = peer[peer.index("    struct {\n        mlk_polyvec r, e1, u;"):].split("\n}",1)[0]
if tail.count("mlk_memcpy(w.input + 32, in + 6144, 32);")!=1 or "mlk_zeroize(&w" not in tail:
    raise ValueError("workspace")
tail = tail.replace("mlk_memcpy(w.input + 32, in + 6144, 32);","mlk_hash_h(w.input + 32, pk, 1184);")
head = """static int NAME(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m)
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t rho[32];
    int rc = mlk_kem_check_pk(pk, NULL);
    if (rc != 0) return rc;
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&public_vector, rho, pk);
    MATRIX;
"""
methods = [("qp_typed","mlk_gen_matrix(&matrix, rho, 1)"),("qp_fused","qp_public_matrix(&matrix, rho)")]
if layout=="BA":
    methods.reverse()
addon = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "public_matrix.h"\n'
for name,matrix in methods:
    addon += head.replace("NAME",name).replace("MATRIX",matrix) + tail + "\n}\n"
addon += "#endif"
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
