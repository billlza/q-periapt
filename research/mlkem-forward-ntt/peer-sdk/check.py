"""Build the private portable SDK unit on each 64-bit CI host."""
import hashlib
import json
import platform
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
root = HERE.parents[2]
if sys.argv[1:] != ["."] or Path.cwd() != root:
    raise SystemExit("run check.py . from the repository root")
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
    extra = """
#if MLK_CONFIG_PARAMETER_SET == 768
#include "prepared_peer.h"
#include "portable_one_shot.h"
#include "check_products.h"
#if defined(QPN_BATCH_PUBLIC_MATRIX) || defined(QPN_SCALAR_KECCAK)
static void qpn_reference_permute(uint64_t scalar[25]) { mlk_keccakf1600_permute(scalar); }
#endif
static void qpn_reference_expand(uint8_t out[6176], const uint8_t key[1184])
{
    mlk_polymat matrix;
    mlk_polyvec vector;
    uint8_t rho[32];
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&vector, rho, key);
    mlk_gen_matrix(&matrix, rho, 1);
    mlk_memcpy(out, &matrix, 4608);
    mlk_memcpy(out + 4608, &vector, 1536);
    mlk_hash_h(out + 6144, key, 1184);
}
#endif"""
    bmi_object = sys.platform == "linux" and platform.machine() == "x86_64"
    if bmi_object:
        extra = extra.replace('#include "prepared_peer.h"',
                              '#define QPN_MLKEM_PEER_BMI 1\n#include "prepared_peer.h"')
    (out / "mlkem_native.c").write_text(source.replace(marker, marker + extra))
    flags = ["-std=c99", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
             "-Wconversion", "-Wsign-conversion", "-Wshadow", "-Wpointer-arith",
             "-Wmissing-prototypes", "-Wstrict-prototypes", "-Wundef", "-I.",
             "-I" + str(HERE), "-I" + str(sysdir / "src"), "-I" + str(vendor)]
    # Linux GCC and Clang have distinct portable sampling schedules.
    compilers = ("clang", "gcc") if sys.platform == "linux" else ("clang",)
    for compiler in compilers:
        for profile in (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O3"]):
            print(compiler, *profile, flush=True)
            objects = []
            if bmi_object:
                # Use the same split as the Cargo build. The driver and
                # CPU dispatch must both be compiled for baseline x86-64.
                subprocess.run([compiler, *flags, *profile, "-mbmi", "-fno-lto", "-c",
                                str(sysdir / "src/peer_bmi.c"), "-o", "bmi.o"], cwd=out, check=True)
                objects.append("bmi.o")
            subprocess.run([compiler, *flags, *profile, str(HERE / "check.c"), *objects,
                            "-o", "check"], cwd=out, check=True)
            subprocess.run([str(out / "check")], input=data, cwd=out, check=True)

    if sys.platform == "linux" and platform.machine() == "aarch64":
        # Test the native x4 layout separately from the portable test unit.
        # Keep the 768-only injection identical to the Cargo build.
        native = """
#if MLK_CONFIG_PARAMETER_SET == 768
#include "prepared_peer.h"
#include "aarch64_one_shot.h"
#include "check_arm_rows.h"
#endif"""
        (out / "mlkem_native.c").write_text(source.replace(marker, marker + native))
        (out / "rows.c").write_text(
            '#include <string.h>\n#include "mlkem_bridge_native.c"\n'
            'int main(void) { return qpn_test_public_rows(); }\n')
        for compiler in compilers:
            march = "-march=armv8-a+nosha3"
            subprocess.run([compiler, march, "-I" + str(sysdir / "src"), "-I" + str(vendor),
                            "-c", str(sysdir / "src/mlkem_bridge_asm.S"), "-o", "asm.o"],
                           cwd=out, check=True)
            for profile in (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O3"]):
                subprocess.run([compiler, march, *flags, *profile, "rows.c", "asm.o", "-o", "rows"],
                               cwd=out, check=True)
                subprocess.run([str(out / "rows")], cwd=out, check=True)
                print(compiler, *profile, "PASS 1024 native matrices and public digests", flush=True)
