"""Assemble a one-process SDK experiment in a dedicated checkout."""
from hashlib import sha256
from pathlib import Path
import sys

src = Path("crates/q-periapt-sdk/src")
library, tests = src / "lib.rs", src / "tests.rs"
def checked(path, digest):
    data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(str(path))
    return data.decode()

old = checked(Path(sys.argv[1]), "d85703ddc0f392e1828c24212bbc3e92b88c16f9523d00664d6f4e76b2f3a2d8")
new = checked(library, "41f710aa87b26a57e2c47fdd7c27c1ab75954df4535ebf93605f31e7ea2285f9")
t = checked(tests, "ee859faea6feb7b3a7703b0f64ef1d45aacb48bdd6a99dad889431254aa85cdc")
layout = sys.argv[2]
if layout not in ("AB", "BA"):
    raise ValueError(layout)

def once(s, before, after):
    if s.count(before) != 1:
        raise ValueError(before)
    return s.replace(before, after)

def kernel(s):
    a = s.index("        fn mul_base_clamped(")
    return s[a:s.index("\n    }", a)]

if once(new, kernel(new), kernel(old)) != old:
    raise ValueError("outside of point multiplication")
a, b = (old, new) if layout == "AB" else (new, old)
s = once(new, kernel(new), kernel(a).replace("fn mul_base_clamped(", "fn alternate(") + "\n\n" + kernel(b))
s = once(s, "        Compact,\n", "        Compact,\n        /// Other benchmark slot.\n        Alternate,\n")
s = once(s, "        Compact(Box<CompactTable>),", "        Compact(Box<CompactTable>),\n        Alternate(Box<CompactTable>),")
s = once(s, "                Table::Compact(t) =>", "                Table::Alternate(t) => t.alternate(*scalar),\n                Table::Compact(t) =>")
s = once(s, "                Compact => Table::Compact", """                X25519Precomputation::Alternate => Table::Alternate(Box::new(CompactTable::create(&point))),
                Compact => Table::Compact""")
start = t.index("    let basic =", t.index("fn prepared_peer_measurements()"))
end = t.index("    let seed =", start)
before, after = ("Alternate","Compact") if layout == "AB" else ("Compact","Alternate")
t = t[:start] + f'''    let old = X25519Precomputation::{before};
    let new = X25519Precomputation::{after};
    let mut control = rt.prepare_peer(pk).expect("control");
    let mut candidate = rt.prepare_peer(pk).expect("candidate");
    assert!(control.precompute_x25519_with(old).expect("old"));
    assert!(candidate.precompute_x25519_with(new).expect("new"));
    let tbytes = std::mem::size_of::<prepared::CompactTable>();
    println!("QP_LAYOUT,{layout}");
''' + t[end:]
start = t.index('        ("pq", 64,')
end = t.index("    ] {",start)
t = t[:start] + '''        ("warm", 64, 2, 3),
        ("short", 8, 4, 5),
        ("medium", 32, 4, 5),
        ("long", 128, 4, 5),
        ("extended", 512, 4, 5),
''' + t[end:]
t = once(t, '''                    if mode == 5 {
                        assert!(obj.precompute_x25519_with(choice).expect("table"));
                    }''','''                    let which = if mode == 4 { old } else { new };
                    assert!(obj.precompute_x25519_with(which).expect("table"));''')
t = once(t,'''                        1 => black_box(&basic).rust_hash(context, fill),
                        2 => black_box(&basic).encapsulate_with(context, fill),
                        3 => black_box(&table).encapsulate_with(context, fill),''','''                        2 => black_box(&control).encapsulate_with(context, fill),
                        3 => black_box(&candidate).encapsulate_with(context, fill),''')
start = t.index("            let (left, right) = if first {")
end = t.index("\n        }\n    }\n}", start)
t = t[:start] + '''            let quad = [first,!first,!first,first].map(|swap| timed(if swap {b} else {a}));
            let reference = timed(0);
            assert_eq!(reference.1.len(), n);
            for pass in &quad {
                assert_eq!(pass.1.len(), n);
                for (x,y) in pass.1.iter().zip(&reference.1) {
                    assert!(x.ciphertext.to_bytes() == y.ciphertext.to_bytes());
                    assert!(bytes(&x.secret).as_bytes() == bytes(&y.secret).as_bytes());
                }
            }
            println!(
                "QP_QUAD,{seed},{label},{n},{block},{first},{},{},{},{}",
                quad[0].0,quad[1].0,quad[2].0,quad[3].0
            );''' + t[end:]
library.write_text(s)
tests.write_text(t)
