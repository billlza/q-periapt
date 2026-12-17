"""Screen equivalent expressions, retaining each input and output identity."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys

here = Path(__file__).resolve().parent
root, cc, out = sys.argv[1:]
src = Path(root) / "crates/q-periapt-mlkem-native-sys/src"
inv = (here / "peer_inverse.h").read_text()
prep = (here / "prepared_peer.h").read_text()
short = inv.replace("""    return (int16_t)((int32_t)((a ^ 0x80000000u) >> 16)
                   - (int32_t)((b ^ 0x80000000u) >> 16));""",
"""    const uint16_t high = (uint16_t)((a >> 16) - (b >> 16) + 32768u);
    return (int16_t)((int32_t)high - 32768);""")
lo = short.replace("    const int16_t t = (int16_t)((int32_t)(uint16_t)(a * 62209u + 32768u) - 32768);",
"""    const uint16_t w = (uint16_t)((uint32_t)(uint16_t)z * 62209u);
    const uint16_t m = (uint16_t)((uint32_t)(uint16_t)x * w + 32768u);
    const int16_t t = (int16_t)((int32_t)m - 32768);""")
wide = lo.replace("""    const uint16_t high = (uint16_t)((a >> 16) - (b >> 16) + 32768u);
    return (int16_t)((int32_t)high - 32768);""",
"""    return (int16_t)((int32_t)(((a - b) ^ 0x80000000u) >> 16) - 32768);""")
direct = (src / "prepared_peer.h").read_text()
plain = inv.replace("qpn_peer_split((int16_t)(b - a), z)", "qpn_peer_mont((int16_t)(b - a), z)")
if len({inv,short,lo,wide,plain}) != 5:
    raise ValueError("variant drift")
for name, inverse, forward in [
        ("narrow", short, prep),
        ("independent", lo, prep),
        ("wide", wide, prep),
        ("inverse", short, direct),
        ("forward", plain, prep),
]:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        for f in ("bench.py", "unit.c"):
            shutil.copy(here / f, p / f)
        (p / "peer_inverse.h").write_text(inverse)
        (p / "prepared_peer.h").write_text(forward)
        print(name, flush=True)
        subprocess.run([sys.executable, "-ISB", str(p / "bench.py"), root, cc, str(Path(out) / name)], check=True)
