"""Build the private portable SDK unit on each 64-bit CI host."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
sysdir = root / "crates/q-periapt-mlkem-native-sys"
vendor = sysdir / "vendor/mlkem-native"
cases = json.loads((root / "crates/q-periapt-backends/vectors/acvp-ml-kem-768.json").read_bytes())["encap"]
if len(cases) != 25:
    raise ValueError("expected the 25 ML-KEM-768 encapsulation cases")
data = bytearray()
for i, case in enumerate(cases):
    for key in ("ek", "m", "c", "k"):
        data.extend(bytes.fromhex(case[key]))
    data.extend(hashlib.shake_256(f"SDK-public-{i}".encode()).digest(32 * 512))

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)
    source = (vendor / "mlkem_native.c").read_text()
    marker = '#include "src/poly_k.c"'
    if source.count(marker) != 1:
        raise ValueError("unexpected SCU")
    extra = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "portable_one_shot.h"\n#endif'
    (out / "mlkem_native.c").write_text(source.replace(marker, marker + extra))
    command = [sys.argv[2], "-std=c99", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
               "-Wconversion", "-Wsign-conversion", "-Wshadow", "-Wpointer-arith",
               "-Wmissing-prototypes", "-Wstrict-prototypes", "-Wundef", "-I.",
               "-I" + str(HERE), "-I" + str(sysdir / "src"), "-I" + str(vendor), str(HERE / "check.c"), "-o", "check"]
    for profile in (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O3"]):
        print(*profile, flush=True)
        subprocess.run(command + profile, cwd=out, check=True)
        subprocess.run([str(out / "check")], input=data, cwd=out, check=True)
