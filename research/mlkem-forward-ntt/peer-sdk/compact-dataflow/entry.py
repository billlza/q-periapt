"""Check the entry invariant of bounds.py for the pinned public lift and all rows."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
from bounds import B, LIMB, add, bind, checked, counts, double, invert, mul, peak, plus, require, square, sub, weak

LIFT = "9329805b17931553b4c3f02e08fe94eca7c8b4e0b7eed4fc4521fb5577d9d6ad"


def encode(x):
    # ct_eq and is_negative compare canonical byte representations.
    h = weak(x)
    q = checked(h + 19) >> 51
    for _ in range(4):
        q = checked(h + q) >> 51
    require(q <= 1, "encode quotient")
    carry = 19 * q
    for _ in range(5):
        carry = checked(h + carry) >> 51


def pow_p58(w):
    # pow22501 is a sequence of squares and products. Both operations
    # preserve [0,LIMB]. Check this once at its largest possible inputs.
    require(w <= LIMB, "pow22501 input")
    require(max(square(LIMB), mul(LIMB, LIMB)) <= LIMB, "pow22501 closure")
    return mul(w, square(LIMB, 2))


def lift():
    # FieldElement51::from_bytes masks every coordinate limb to 51 bits.
    u = B - 1
    encode(u)
    encode(B - 1)  # MINUS_ONE
    y_mont = mul(sub(u, 1), invert(add(u, 1)))
    encode(y_mont)
    # CompressedEdwardsY::decompress masks the sign bit and reloads y.
    # EDWARDS_D, EDWARDS_D2 and SQRT_M1 use limbs less than B.
    y = B - 1
    yy = square(y)
    a, b = sub(yy, 1), add(mul(yy, B - 1), 1)
    b3 = mul(square(b), b)
    b7 = mul(square(b3), b)
    r = mul(mul(a, b3), pow_p58(mul(a, b7)))
    for t in (mul(b, square(r)), a, sub(0, a), mul(sub(0, a), B - 1)):
        encode(t)
    r = max(r, mul(B - 1, r))
    encode(r)
    r = max(r, sub(0, r))
    x = max(r, sub(0, r))
    return x, y, 1, mul(x, y)


def cofactor(p):
    return double(double(double(p, False), False), True)


def check_point(p):
    require(len(p) == 4 and all(0 <= x <= LIMB for x in p), "table entry")


def check():
    p = lift()
    check_point(p)
    check_point(cofactor(p))  # public small-order check
    upper = []
    for i in range(16):
        m = p
        for j in range(8):
            if j:
                m = plus(m, p)
            check_point(m)
            upper.append(max(m))
        if i != 15:
            # Last entry is 8P. Four cofactor multiplications and one
            # doubling by addition supply the other 13 powers of two.
            p = m
            for _ in range(4):
                p = cofactor(p)
                check_point(p)
            p = plus(p, p)
            check_point(p)
    require(len(upper) == 128, "table size")
    for bad in ((0, 0, 0, LIMB+1), (0, -1, 0, 0), (0, 0, 0)):
        try:
            check_point(bad)
        except ValueError:
            continue
        raise ValueError("invalid table accepted")
    print(json.dumps(dict(entries=len(upper), entry_max=max(upper), admitted=LIMB,
                          calls=dict(counts), maxima=dict(peak)), sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--model-only"]:
        print("UNBOUND entry model")
    else:
        root, archive = map(Path, sys.argv[1:])
        bind(root, archive)
        with tarfile.open(archive, "r:gz") as package:
            data = package.extractfile("curve25519-dalek-5.1.0/src/montgomery.rs").read()
        prefix = b"pub fn to_edwards("
        require(data.count(prefix) == 1, "lift definition")
        body = data.split(prefix)[1].split(b"\n    }", 1)[0]
        digest = hashlib.sha256(body).hexdigest()
        print("to_edwards", digest)
        require(digest == LIFT, "lift drift")
    check()
