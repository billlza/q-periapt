"""Create a disposable SDK and privately namespaced C fixture. Never edit the checkout."""
from hashlib import sha256
from pathlib import Path
import sys, shutil, subprocess

here=Path(__file__).resolve().parent
src=here.parent.parent/"provider-comparison"
out=Path(sys.argv[1]).resolve()
cc=sys.argv[2]
if cc not in ("clang","gcc"):
    raise ValueError("compiler")
root=Path.cwd()
(out/"repo").symlink_to(root,target_is_directory=True)
fixture=out/"fixture"
trial=out/"trial"
trial.mkdir()
lib=root/"crates/q-periapt-mlkem-native-sys"
vendor=lib/"vendor/mlkem-native"
def once(s,a,b):
    if s.count(a)!=1:
        raise ValueError(a)
    return s.replace(a,b)
def pinned(p,h):
    b=p.read_bytes()
    if sha256(b).hexdigest()!=h:
        raise ValueError(p)
    return b.decode()
peer=pinned(lib/"src/prepared_peer.h","d386e93eefccc436b007685318550291f6b1616db3d5b5558bdbb9b261d97aad")
scu=pinned(vendor/"mlkem_native.c","82b19210ff7f9cf6695657df4522f7fc572e45ac170e2069b344aebf70186d8e")
for name in ("mlkem_config.h","mlkem_bridge.h","mlkem_bridge_portable.c","mlkem_bridge.c"):
    text=(lib/"src"/name).read_text()
    (trial/name).write_text(text.replace("qpn_mlkem_","qp_trial_mlkem_"))
tail=peer[peer.index("    struct {\n        mlk_polyvec r, e1, u;"):].split("\n}",1)[0]
tail=once(tail,"mlk_memcpy(w.input + 32, in + 6144, 32);","mlk_hash_h(w.input + 32, pk, 1184);")
public=(here.parent/"public_matrix.h").read_text().split("static int qp_check_matrix")[0]
addon="""
#if MLK_CONFIG_PARAMETER_SET == 768
#include "prepared_peer.h"
"""+public+"""
static int qp_fused(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m)
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t rho[32];
    int rc = mlk_kem_check_pk(pk, NULL);
    if (rc != 0) return rc;
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&public_vector, rho, pk);
    qp_public_matrix(&matrix, rho);
"""+tail+"\n}\n#endif"
anchor='#include "src/poly_k.c"'
(trial/"mlkem_native.c").write_text(once(scu,anchor,anchor+addon))
shutil.copyfile(here/"trial.c",trial/"trial.c")
subprocess.run([cc,"-std=c99","-O3","-fPIC","-pedantic-errors","-Wall","-Wextra","-Werror",
                "-Wconversion","-Wsign-conversion","-Wshadow","-Wpointer-arith","-Wmissing-prototypes",
                "-Wstrict-prototypes","-Wundef","-I.","-I"+str(lib/"src"),"-I"+str(vendor),
                "-c","trial.c","-o","trial.o"],cwd=trial,check=True)
subprocess.run(["ar","rcs","libqp_trial_c.a","trial.o"],cwd=trial,check=True)
shutil.copyfile(here/"trial.rs.in",trial/"lib.rs")
(trial/"Cargo.toml").write_text('[package]\nname="qp-trial"\nversion="0.0.0"\nedition="2021"\npublish=false\n[lib]\npath="lib.rs"\n')
(trial/"build.rs").write_text('fn main(){ println!("cargo:rustc-link-search=native={}", env!("CARGO_MANIFEST_DIR")); println!("cargo:rustc-link-lib=static=qp_trial_c"); }\n')
shutil.copytree(root/"crates/q-periapt-sdk/src",fixture/"src")
manifest=once((src/"Cargo.toml.in").read_text(),"[dev-dependencies]\n",'[dev-dependencies]\nqp-trial={path="../trial"}\n')
(fixture/"Cargo.toml").write_text(manifest)
lock=once((src/"Cargo.lock.in").read_text(),' "q-periapt-sig",\n "sha2",\n "subtle",\n "zeroize",\n]\n\n[[package]]\nname = "quote"',
          ' "q-periapt-sig",\n "qp-trial",\n "sha2",\n "subtle",\n "zeroize",\n]\n\n[[package]]\nname = "qp-trial"\nversion = "0.0.0"\n\n[[package]]\nname = "quote"')
(fixture/"Cargo.lock").write_text(lock)
test=fixture/"src/tests.rs"
providers=(src/"compare.rs.in").read_text().split("#[test]\nfn compare_providers()")[0]
test.write_text(test.read_text()+"\nmod portable_trial {\nuse super::*;\n"+providers+(here/"compare.rs.in").read_text()+"\n}\n")
for p in [trial/"trial.o",trial/"mlkem_native.c",fixture/"Cargo.lock",test]:
    print(sha256(p.read_bytes()).hexdigest(),p.relative_to(out),flush=True)
