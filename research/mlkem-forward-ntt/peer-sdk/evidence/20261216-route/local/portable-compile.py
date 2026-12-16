from pathlib import Path
import subprocess, tempfile, hashlib, sys
root=Path(sys.argv[1]).resolve()/"crates/q-periapt-mlkem-native-sys"
src=root/"src"
vendor=root/"vendor/mlkem-native"
with tempfile.TemporaryDirectory() as tmp:
    out=Path(tmp)
    s=(vendor/'mlkem_native.c').read_text()
    marker='#include "src/poly_k.c"'
    if s.count(marker)!=1: raise ValueError("unexpected SCU")
    (out/'mlkem_native.c').write_text(s.replace(marker,marker+'\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#endif'))
    common=['clang','-std=c99','-pedantic-errors','-Wall','-Wextra','-Werror','-Wconversion','-Wsign-conversion','-Wshadow','-Wpointer-arith','-Wmissing-prototypes','-Wstrict-prototypes','-Wundef','-fvisibility=hidden','-O3','-ffreestanding','-DQPN_MLKEM_FREESTANDING','-I.','-I'+str(src),'-I'+str(vendor),'-c',str(src/'mlkem_bridge_portable.c'),'-o','unit.o']
    print(subprocess.check_output(['clang','--version'],text=True).splitlines()[0])
    for target in ['x86_64-none-elf','i386-none-elf','aarch64-none-elf','aarch64_be-none-elf','thumbv7em-none-eabihf','wasm32-unknown-unknown']:
        subprocess.run([*common,'--target='+target],cwd=out,check=True)
        data=(out/'unit.o').read_bytes()
        print(target,len(data),hashlib.sha256(data).hexdigest(),flush=True)
