"""Build a disposable, checksum-pinned copy of dalek with explicit width bounds.
No edits to the registry, SDK, lock, release profile or dataflow checker.
"""
from pathlib import Path
from hashlib import sha256
import difflib, sys, tarfile, tomllib

PIN = "744a8cb698bd7c97a9b54bbd01ee9b3dca6a140b49b926562868302ea5f791d0"
def transform(src):
    if sha256(src).hexdigest() != PIN:
        raise ValueError("field source changed")
    text=src.decode()
    def edit(old,new):
        nonlocal text
        if text.count(old)!=1:
            raise ValueError(old)
        text=text.replace(old,new)
    # Addition fits 65 bits. Evaluate the subtraction with a multiple of
    # 2^64 as bias. On the documented domain the low word is the exact
    # integer, because 0 <= left + 16p - right <= u64::MAX.
    edit("self.0[i] += _rhs.0[i];", """debug_assert!(self.0[i].checked_add(_rhs.0[i]).is_some());
            self.0[i] = (u128::from(self.0[i]) + u128::from(_rhs.0[i])) as u64;""")
    edit("self.0[i] + SIXTEEN_P[i] - _rhs.0[i]", """debug_assert!(self.0[i].checked_add(SIXTEEN_P[i]).is_some());
            debug_assert!(_rhs.0[i] <= SIXTEEN_P[i]);
            ((1u128 << 64) + u128::from(self.0[i]) + u128::from(SIXTEEN_P[i])
                - u128::from(_rhs.0[i])) as u64""")
    edit("core::array::from_fn(|i| SIXTEEN_P[i] - self.0[i])", """core::array::from_fn(|i| {
            debug_assert!(self.0[i] <= SIXTEEN_P[i]);
            ((1u128 << 64) + u128::from(SIXTEEN_P[i]) - u128::from(self.0[i])) as u64
        })""")
    edit("let a: &[u64; 5] = &self.0;\n        let b: &[u64; 5] = &_rhs.0;",
         "let a = bounded_limbs(self.0);\n        let b = bounded_limbs(_rhs.0);")
    edit("fn square_limbs(mut a: [u64; 5]) -> [u64; 5] {",
         "fn square_limbs(a: [u64; 5]) -> [u64; 5] {\n    let mut a = bounded_limbs(a);")
    edit("/// Given the limbs of", """// Multiplication and squaring both require limbs strictly below 2^54.
#[inline(always)]
fn bounded_limbs(a: [u64; 5]) -> [u64; 5] {
    a.map(|x| {
        debug_assert!(x < (1u64 << 54));
        x & ((1u64 << 54) - 1)
    })
}

/// Given the limbs of""")
    return text.encode()

if __name__=="__main__":
    archive,temp=map(Path,sys.argv[1:])
    dep,=[p for p in tomllib.loads(Path("Cargo.lock").read_text())["package"] if p["name"]=="curve25519-dalek"]
    if dep['version']!="5.1.0" or sha256(archive.read_bytes()).hexdigest()!=dep['checksum']:
        raise ValueError("crate changed")
    with tarfile.open(archive,'r:gz') as t:
        t.extractall(temp,filter="data")
    root=temp/"curve25519-dalek-5.1.0"
    p=root/"src/backend/serial/u64/field.rs"
    raw=p.read_bytes()
    patched=transform(raw)
    p.write_bytes(patched)
    diff=difflib.unified_diff(raw.decode().splitlines(True),patched.decode().splitlines(True),
          "a/src/backend/serial/u64/field.rs","b/src/backend/serial/u64/field.rs")
    (temp/"field.patch").write_text("".join(diff))
    print(dep["checksum"],PIN,sha256(patched).hexdigest())
