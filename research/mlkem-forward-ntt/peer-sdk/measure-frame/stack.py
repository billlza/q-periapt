"""Local GCC stack and object comparison, using the SDK's C translation unit."""
import sys, tempfile, subprocess
from pathlib import Path
root=Path(sys.argv[1]).resolve()
here=Path(__file__).resolve().parent
bridge=root/"crates/q-periapt-mlkem-native-sys"
vendor=bridge/"vendor/mlkem-native"
src=bridge/"src"
marker='#include "src/poly_k.c"'
text=(vendor/"mlkem_native.c").read_text()
assert text.count(marker)==1
text=text.replace(marker,marker+'\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "portable_one_shot.h"\n#endif')
print(subprocess.check_output(["gcc","--version"],text=True).splitlines()[0])
for case in (src,here):
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        (tmp/'mlkem_native.c').write_text(text)
        (tmp/'bridge.c').write_text('#include "mlkem_bridge_portable.c"\n')
        subprocess.run(["gcc","-O3","-std=c99","-Werror","-Wall","-fPIC","-fstack-usage","-march=x86-64","-mtune=generic","-I.","-I"+str(case),"-I"+str(src),"-I"+str(vendor),"-c","bridge.c"],cwd=d,check=True)
        print("prior" if case==src else "shared",subprocess.check_output(["size","bridge.o"],cwd=d,text=True).strip())
        for row in (tmp/'bridge.su').read_text().splitlines():
            if any(name in row for name in ["qpn_peer_noise","apply_peer","public_","parallel_permute","prepare_peer","one_shot","encapsulate_derand","qpn_peer_encrypt"]):
                print(row.rsplit('/',1)[-1])
