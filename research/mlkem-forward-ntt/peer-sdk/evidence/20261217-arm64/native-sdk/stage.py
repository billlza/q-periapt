"""Create a disposable SDK and privately namespaced C fixture. Never edit the checkout."""
from hashlib import sha256
from pathlib import Path
import sys, shutil, subprocess

here=Path(__file__).resolve().parent
src=here.parent/"provider-comparison"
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
peer=pinned(lib/"src/prepared_peer.h","ff215a8f65da2daa611a51796a863a62dfa4fc9e8de4b54071eebd8a7c1bc9a1")
scu=pinned(vendor/"mlkem_native.c","82b19210ff7f9cf6695657df4522f7fc572e45ac170e2069b344aebf70186d8e")
for name in ("mlkem_config.h","mlkem_bridge.h","mlkem_bridge_native.c","mlkem_bridge_asm.S","mlkem_fips202_aarch64.h","mlkem_bridge.c"):
    text=(lib/"src"/name).read_text()
    (trial/name).write_text(text.replace("qpn_mlkem_","qp_trial_mlkem_"))
import platform, runpy
if platform.machine()!='aarch64' or sys.byteorder!='little':
    raise ValueError("requires little-endian AArch64")
mode=sys.argv[3]
if mode!='neon': raise ValueError(mode)
sha3=mode=='sha3'
impl=runpy.run_path(str(here/"linear.py"))["implementation"]
control=pinned(here/"control.h","643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361")
(trial/"candidate.h").write_text(impl(control,sha3,[2]))
addon="""
#if MLK_CONFIG_PARAMETER_SET == 768
#include "prepared_peer.h"
#include "candidate.h"
#endif
"""
anchor='#include "src/poly_k.c"'
(trial/"mlkem_native.c").write_text(once(scu,anchor,anchor+addon))
shutil.copyfile(here/"trial.c",trial/"trial.c")
subprocess.run([cc,"-march=armv8-a+nosha3","-std=c99","-O3","-fPIC","-pedantic-errors","-Wall","-Wextra","-Werror",
                "-Wconversion","-Wsign-conversion","-Wshadow","-Wpointer-arith","-Wmissing-prototypes",
                "-Wstrict-prototypes","-Wundef","-I.","-I"+str(lib/"src"),"-I"+str(vendor),
                "-c","trial.c","-o","trial.o"],cwd=trial,check=True)
subprocess.run([cc,"-march=armv8-a+nosha3","-fPIC","-I.","-I"+str(lib/"src"),"-I"+str(vendor),
                "-c","mlkem_bridge_asm.S","-o","asm.o"],cwd=trial,check=True)
subprocess.run(["ar","rcs","libqp_trial_c.a","trial.o","asm.o"],cwd=trial,check=True)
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
for p in [trial/"candidate.h",trial/"trial.o",trial/"asm.o",trial/"mlkem_native.c",fixture/"Cargo.lock",test]:
    print(sha256(p.read_bytes()).hexdigest(),p.relative_to(out),flush=True)
