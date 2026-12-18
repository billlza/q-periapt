"""Add a release direct-path check. Require the precise AVX2 identifier for each executable."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
side = sys.argv[2]
if side not in ('A', 'B'):
    raise ValueError(side)
fixture = root / 'release.rs.in'
text = fixture.read_text()
anchor = '        let mut peer = rt.prepare_peer(key).expect("prepared");'
if text.count(anchor) != 1:
    raise ValueError('release fixture differs')
extra = '''        for j in 0..8u8 {
            let context = [k, 0xff, j];
            let ct = rt.encapsulate(key, &context).expect("direct encapsulation");
            let secret = owner.decapsulate(&ct.ciphertext, &context).expect("direct return");
            let left = secret.export_for_protocol().expect("direct export");
            let right = ct.secret.export_for_protocol().expect("direct export");
            assert!(left.as_bytes() == right.as_bytes());
        }
'''
fixture.write_text(text.replace(anchor, extra + anchor))
check = root / 'verify.py'
text = check.read_text()
original = "'dispatch':{'portable-c','x86_64-native-arith+fips202-avx2','x86_64-chained-avx512'}"
expected = 'x86_64-native-arith+fips202-avx2' + ('+row-768' if side == 'B' else '')
if text.count(original) != 1:
    raise ValueError('provider verifier differs')
check.write_text(text.replace(original, "'dispatch':{'" + expected + "'}"))
