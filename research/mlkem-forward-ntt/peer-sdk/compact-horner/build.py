"""Compare the Compact multiply methods from two SDK sources."""
from pathlib import Path
import hashlib
import sys

here = Path(__file__).resolve().parent
before, after, dest = map(Path, sys.argv[1:])
dest.mkdir(exist_ok=True)
(dest / "src").mkdir(exist_ok=True)


def pieces(path):
    code = path.read_text(encoding="utf-8")
    start = code.index("    use curve25519_dalek::{edwards::EdwardsPoint")
    multiply = code.index("        fn mul_base_clamped", start)
    finish = code.index("    #[test]", multiply)
    print("SDK", hashlib.sha256(path.read_bytes()).hexdigest())
    return code[start:multiply], code[multiply:finish].rstrip().removesuffix("}").rstrip()


old, new = pieces(before), pieces(after)
if old[0] != new[0] or old[1] == new[1]:
    raise ValueError("expected a multiply-only difference")
print("SETUP", hashlib.sha256(new[0].encode()).hexdigest())
src = (here / "driver.rs.txt").read_text(encoding="utf-8")
src = src.replace("// SDK TABLE", new[0] + old[1].replace("fn mul_base_clamped(", "fn control(")
                  + "\n" + new[1] + "\n    }")
(dest / "src/main.rs").write_text(src, encoding="utf-8")
for name in ("Cargo.toml", "Cargo.lock"):
    (dest / name).write_bytes((here / (name + ".txt")).read_bytes())
