"""Unsigned interval checks for Compact's serial FieldElement51 arithmetic.

This is a source-level model of the listed functions, not an automatic
translation of LLVM IR. It does not replace the binary dataflow check.
All values in the model are inclusive upper bounds with lower bound zero.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tomllib

CRATE = "94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f"
SDK = "9a65b8b3ae39cc6245a1eee5016f52fa2a6744054f4c07b604e1998f9430874c"
PINS = {
    "backend/serial/u64/field.rs": "744a8cb698bd7c97a9b54bbd01ee9b3dca6a140b49b926562868302ea5f791d0",
    "backend/serial/u64/constants.rs": "285e15d3696628dbd05712af0ce6fea88b100ca25c3f783a114abb45a4234711",
    "backend/serial/curve_models.rs": "0f318062f526b2a343b4752ed16a94998af9e25e79282608ed6ef5264927bcac",
    "field.rs": "9129d87e80e6d5ac100997631e79e1dab9c2e8658edcca0c7a5fe16da4b54abb",
    "edwards.rs": "5e71220c81547eeb0939ac9c6386fd32aad4a014e7b98b60170abfa6210fc3af",
}
B = 1 << 51
# A single weak reduction on any u64 limb folds at most 8191*19.
LIMB = B - 1 + 8191 * 19
counts = Counter()
peak = Counter()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def bind(root, archive):
    require(hashlib.sha256((root/"crates/q-periapt-sdk/src/lib.rs").read_bytes()).hexdigest() == SDK, "SDK drift")
    deps = tomllib.loads((root/"Cargo.lock").read_text())["package"]
    package, = (dep for dep in deps if dep["name"] == "curve25519-dalek")
    require(package["version"] == "5.1.0" and package["checksum"] == CRATE, "dalek drift")
    require(hashlib.sha256(archive.read_bytes()).hexdigest() == CRATE, "archive drift")
    with tarfile.open(archive, "r:gz") as t:
        actual = {p: hashlib.sha256(t.extractfile("curve25519-dalek-5.1.0/src/"+p).read()).hexdigest()
                  for p in PINS}
    print(json.dumps(actual, sort_keys=True))
    require(actual == PINS, "review changed arithmetic sources")


def checked(x, bits=64):
    require(0 <= x < 1 << bits, f"u{bits} overflow")
    peak[f"u{bits}"] = max(peak[f"u{bits}"], x)
    return x


def add(a, b):
    counts["add"] += 1
    return checked(a+b)


def weak(x):
    return checked(B-1+19*(checked(x) >> 51))


def sub(a, b):
    counts["sub_or_neg"] += 1
    require(b <= 16*(B-19), "borrow from 16p")
    return weak(checked(a+16*(B-1)))


def mul(a, b):
    # The five coefficient sums for both multiply and square have
    # non-negative terms with total weights 77, 59, 41, 23, 5.
    # Each partial product and partial sum is bounded by the whole.
    require(max(a,b) < 1 << 54, "multiplication input")
    peak["input"] = max(peak["input"], a, b)
    checked(19*max(a,b))
    carry = 0
    for weight in (77,59,41,23,5):
        limb = checked(weight*a*b+carry, 128)
        carry = checked(limb >> 51)
    folded = checked(B-1+checked(19*carry))
    result = checked(B-1+(folded >> 51))
    require(result <= LIMB, "output invariant")
    counts["product_including_square"] += 1
    return result


def square(a, n=1):
    require(0 < n <= 100, "square count")
    for _ in range(n):
        a = mul(a, a)
    return a


def invert(w):
    t0 = square(w)
    t2 = mul(w, square(t0, 2))
    t3 = mul(t0, t2)
    t5 = mul(t2, square(t3))
    t7 = mul(square(t5,5), t5)
    t9 = mul(square(t7,10), t7)
    t11 = mul(square(t9,20), t9)
    t13 = mul(square(t11,10), t7)
    t15 = mul(square(t13,50), t13)
    t17 = mul(square(t15,100), t15)
    t19 = mul(square(t17,50), t13)
    return mul(square(t19,5), t3)


def coords(x,y,z,t,extended=True):
    result = (mul(x,t), mul(y,z), mul(z,t))
    return result + (mul(x,y),) if extended else result


def plus(p,q):
    x,y,z,t = p
    u,v,w,r = q
    pp = mul(add(y,x), add(v,u))
    mm = mul(sub(y,x), sub(v,u))
    tt = mul(t, mul(r,B-1))  # EDWARDS_D2
    zz = mul(z,w)
    two = add(zz,zz)
    return coords(sub(pp,mm), add(pp,mm), add(two,tt), sub(two,tt))


def double(p, extended):
    x,y,z = p[:3]
    xx,yy,zz = square(x),square(y),checked(2*square(z))
    s,d = add(yy,xx), sub(yy,xx)
    return coords(sub(square(add(x,y)),s),s,d,sub(zz,d),extended)


def run():
    # Covers identity and all selected rows when the input point's
    # four coordinates are weakly reduced. Check closure for every row.
    point = (LIMB,)*4
    require(max(plus(point, point)) <= LIMB, "table addition")
    for extended in (False, True):
        require(max(double(point, extended)) <= LIMB, "doubling closure")
    neg = sub(0, LIMB)
    signed = (max(neg,LIMB), LIMB, LIMB, max(neg,LIMB))
    # Overapproximate every possible nibble and carry after clamping.
    for index in range(64):
        for nibble in range(8 if index == 63 else 16):
            for carry in (0,1):
                d = nibble + carry
                c = (d+8) >> 4 if index < 63 else 0
                require(d+8 <= 255 and c <= 1 and abs(d-16*c) <= 8, "digit")
    result = (0,1,1,0)
    for col in reversed(range(4)):
        if col < 3:
            for i in range(3):
                result = double(result, i == 2)
            result = plus(result,result)
        for _ in range(16):
            result = plus(result,signed)
    _,y,z,_ = result
    u = mul(add(z,y), invert(sub(z,y)))
    # to_bytes performs one weak reduction, five quotient
    # carries and a last chain of additions with q*19.
    h = weak(u)
    q = checked(h+19) >> 51
    for _ in range(4):
        q = checked(h+q) >> 51
    require(q <= 1, "canonical quotient")
    carry = 19*q
    for _ in range(5):
        carry = checked(h+carry) >> 51
    report = dict(maxima=dict(peak), calls=dict(counts), point_limb_bound=LIMB)
    for case in (lambda: sub(0,16*(B-19)+1), lambda: mul(1<<54,1),
                 lambda: checked(1<<64), lambda: checked(1<<128,128)):
        try:
            case()
        except ValueError:
            continue
        raise ValueError("invalid bound accepted")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--model-only"]:
        print("UNBOUND arithmetic model")
    else:
        root, archive = map(Path, sys.argv[1:])
        bind(root, archive)
    run()
