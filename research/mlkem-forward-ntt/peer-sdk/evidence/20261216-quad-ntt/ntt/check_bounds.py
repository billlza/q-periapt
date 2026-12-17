"""Compile the two real forward paths and check every coefficient in four endpoint examples."""
from pathlib import Path
from hashlib import sha256
import json, sys, subprocess, tempfile
here=Path(__file__).resolve().parent
lib=Path(sys.argv[1]).resolve()/"crates/q-periapt-mlkem-native-sys"
vendor=lib/"vendor/mlkem-native"
src=lib/"src"
cc=sys.argv[2]
if cc not in ("clang","gcc"):
    raise ValueError("compiler")
test=json.loads((here/"bounds.json").read_text())
candidate=(here.parent/"sdk/candidate.h").read_bytes()
functions=(here/"transform.h").read_bytes().split(b"static inline void qpt_inv_layer")[0]
scu=(vendor/"mlkem_native.c").read_bytes()
if (sha256(candidate).hexdigest()!=test["header"] or functions not in candidate or
    (vendor/"src/zetas.inc").read_bytes()!=(here/"zetas.inc").read_bytes() or
    sha256(scu).hexdigest()!="82b19210ff7f9cf6695657df4522f7fc572e45ac170e2069b344aebf70186d8e"):
    raise ValueError("source mismatch")
vectors=[]
for case in test["cases"]:
    for w in case["witnesses"]:
        if len(w["coeffs"])!=256 or max(map(abs,w["coeffs"]))>case["box"] or w["index"] not in range(256):
            raise ValueError("domain")
        vectors.append("{"+str(w["index"])+","+str(w["expected"])+",{"+",".join(map(str,w["coeffs"]))+"}}")
if len(vectors)!=4:
    raise ValueError("witness count")
driver="""static const struct example { unsigned i; int16_t expected; int16_t r[256]; } vectors[4]={
"""+",\n".join(vectors)+"""
};
static int test_extrema(void) {
    for (unsigned n=0; n<4; ++n) {
        mlk_polyvec a, b;
        mlk_polyvec_mulcache c, d;
        for (unsigned k=0;k<3;++k) memcpy(a.vec[k].coeffs,vectors[n].r,sizeof(vectors[n].r));
        memcpy(&b,&a,sizeof(b));
        mlk_polyvec_ntt(&a);
        mlk_polyvec_mulcache_compute(&c,&a);
        qpt_forward(&b,&d);
        if (memcmp(&a,&b,sizeof(a)) || memcmp(&c,&d,sizeof(c))) return 1;
        if (a.vec[0].coeffs[vectors[n].i]!=vectors[n].expected) return 2;
        printf("PASS index %u value %d, full polynomial and cache match\\n",vectors[n].i,(int)vectors[n].expected);
    }
    return 0;
}
"""
anchor=b'#include "src/poly_k.c"'
if scu.count(anchor)!=1:
    raise ValueError("anchor")
with tempfile.TemporaryDirectory() as tmp:
    out=Path(tmp)
    (out/"mlkem_native.c").write_bytes(scu.replace(anchor,anchor+b'\n#if MLK_CONFIG_PARAMETER_SET == 768\n'+functions+driver.encode()+b'\n#endif\n'))
    (out/"driver.c").write_text('#include <stdio.h>\n#include <string.h>\n#include "mlkem_bridge_portable.c"\nint main(void) { return test_extrema(); }\n')
    for flags in (["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O3"]):
        print(cc,*flags,flush=True)
        subprocess.run([cc,"-std=c99","-pedantic-errors","-Wall","-Wextra","-Werror","-Wconversion",
                        "-Wsign-conversion","-Wshadow","-I.","-I"+str(src),"-I"+str(vendor),
                        "driver.c","-o","test",*flags],cwd=out,check=True)
        subprocess.run([str(out/"test")],cwd=out,check=True)
