"""Build independent release examples with the SDK Compact methods left intact."""
from pathlib import Path
import hashlib
import sys

before, after, dest = map(Path, sys.argv[1:])
here = Path(__file__).resolve().parent.parent / 'compact-pairs'
src = (here / 'driver.rs.txt').read_text()
src = src[:src.index("    type Setup")] + src[src.index("    fn bytes"):src.index("    pub(super) fn run()")]
src = src.replace("fn time(setup: Setup, ", "fn time(").replace("let table = setup(", "let table = CompactTable::create(")
src = src.replace("                let a = CompactTable::control(&p);\n", "")
src = src.replace("                assert_eq!(a.0, b.0);\n", "")
src = src.replace("                    assert_eq!(a.mul_base_clamped(s), expected);\n", "")
src = src.replace(" entries={}", "").replace('", points * ROWS * 8);', '");')
src = src.replace("    fn verify()", "    pub(super) fn verify()")
src += """    pub(super) fn exercise() {
        let points: Vec<_> = (0..16).map(|i| G.mul_clamped(bytes(i))).collect();
        black_box(time(&points, 2, 32));
    }
}
fn main() { compact::verify(); compact::exercise(); }
"""

def body(path):
    text = path.read_text()
    start = text.index("    use curve25519_dalek::{edwards::EdwardsPoint")
    end = text.index("    /// Public storage and setup trade-off", start)
    return text[start:end].split("    #[test]", 1)[0]

a, b = body(before), body(after)
marker = "        fn mul_base_clamped"
if a == b or a[a.index(marker):] != b[b.index(marker):]:
    raise ValueError("expected different constructors with identical scalar methods")
for tag, table in [("control", a), ("candidate", b)]:
    code = src.replace("// SDK TABLE", table)
    (dest / (tag + ".rs")).write_text(code)
    print(tag, hashlib.sha256(code.encode()).hexdigest())
