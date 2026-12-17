"""Compare two first-layer schedules against c83c9d2d in separate shared objects."""
from pathlib import Path
import shutil, subprocess, sys, tempfile
here = Path(__file__).resolve().parent
root, cc, dest = sys.argv[1:]
src = Path(root) / "crates/q-periapt-mlkem-native-sys/src"
# Compressing the first-layer operands is valid only after the
# three-polynomial portable dot product, including the mulcache term.
bound = (6 * 4095 * 32768 + 3329 * 32768) // 65536
if bound != 13949 or 2 * bound > 32767:
    raise ValueError("dot product exceeds the halfword schedule")
print("First-layer input bound", bound, flush=True)
for label in ("wide", "dot"):
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp)
        for name in ("check.py", "check.c", "bench.py", "unit.c"):
            shutil.copyfile(here / name, d / name)
        shutil.copyfile(src / "prepared_peer.h", d / "prepared_peer.h")
        shutil.copyfile(here / (label + ".h"), d / "peer_inverse.h")
        if label == "dot":
            f = d / "check.c"
            data = f.read_text().replace("    qpn_peer_inverse(p);", """    int16_t wide[256];
    int in_range = 1;
    memcpy(wide, input, sizeof(wide));
    for (unsigned i = 0; i < 256; ++i) {
        if (input[i] < -13950 || input[i] > 13950) in_range = 0;
        p[i] = (int16_t)(((int32_t)input[i] * 13950) / 32768);
    }
    int16_t limited[256];
    memcpy(limited, p, sizeof(limited));
    qpn_peer_inverse_full(wide);
    qpn_peer_inverse_full(limited);
    qpn_peer_inverse(p);
    REQUIRE(memcmp(p, limited, sizeof(limited)) == 0);
    if (in_range) {
        memcpy(p, input, sizeof(wide));
        qpn_peer_inverse(p);
        REQUIRE(memcmp(p, wide, sizeof(wide)) == 0);
    }
    memcpy(p, wide, sizeof(wide));""")
            f.write_text(data)
        print("Testing", label, flush=True)
        out = Path(dest) / label
        subprocess.run([sys.executable, "-ISB", str(d/"bench.py"), root, cc, str(out)], check=True)
        with (out/"check.txt").open("w") as f:
            subprocess.run([sys.executable, "-ISB", str(d/"check.py"), root, cc], stdout=f, check=True)
        print((out/"check.txt").read_text(), flush=True)
