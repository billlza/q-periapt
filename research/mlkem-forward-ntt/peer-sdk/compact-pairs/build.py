"""Generate a small paired benchmark from two checked-out SDK revisions."""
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
    create = code.index("        fn create(point: &EdwardsPoint)", start)
    multiply = code.index("        fn mul_base_clamped", create)
    finish = code.index("    /// Public storage and setup trade-off", multiply)
    body = code[multiply:finish].split("    #[test]", 1)[0]
    print("SDK", hashlib.sha256(path.read_bytes()).hexdigest())
    return code[start:create], code[create:multiply], body


old, new = pieces(before), pieces(after)
if old[0] != new[0] or old[2] != new[2] or old[1] == new[1]:
    raise ValueError("expected a setup-only difference")
print("MULTIPLY", hashlib.sha256(new[2].encode()).hexdigest())
src = (here / "driver.rs.txt").read_text(encoding="utf-8")
src = src.replace("// SDK TABLE", new[0] + new[1] + old[1].replace(
    "fn create(", "fn control(") + new[2])
(dest / "src/main.rs").write_text(src, encoding="utf-8")
for name in ("Cargo.toml", "Cargo.lock"):
    (dest / name).write_bytes((here / (name + ".txt")).read_bytes())
