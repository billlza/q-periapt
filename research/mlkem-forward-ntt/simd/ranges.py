# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exact intervals and attaining inputs for the two forward butterfly schedules."""
import ctypes
import hashlib
import struct

Q, N, R = 3329, 256, 65536
QINV = pow(Q, -1, R)
EXPECTED = {
    "montgomery": [5030, 6797, 8519, 10373, 12264, 14129, 16117],
    "shoup": [4992, 6656, 8320, 9984, 11648, 13312, 14976],
}


def check(valid, context):
    if not valid:
        raise ValueError(context)


def center(n, modulus):
    h = modulus // 2
    return (n + h) % modulus - h


def multiplier(k, mont):
    root = pow(17, int(format(k, "07b")[::-1], 2), Q)
    z = center(root * R, Q)
    c = z * QINV % R

    def product(y):
        if not mont:
            return center(y * root, Q)
        m = center(y * c, R)
        t, rem = divmod(y * z - m * Q, R)
        check(rem == 0 and abs(t) <= 2496, ("Montgomery product", k, y))
        return t
    return product


def intervals(mont):
    # Different incoming indices within each block depend on disjoint input
    # coordinates. Each is independently selectable in the same interval.
    blocks = [(1-Q, Q-1)]
    levels, maxima = [], []
    for depth in range(7):
        following, layer = [], []
        for k, (lo, hi) in enumerate(blocks, 1 << depth):
            t = multiplier(k, mont)
            values = [t(y) for y in range(lo, hi+1)]
            mn, mx = min(values), max(values)
            # The two endpoint translates of [lo, hi] overlap or touch.
            check(hi-lo+1 >= mx-mn, ("gap", k))
            layer.append((lo, hi, mn, mx, lo+values.index(mn), lo+values.index(mx)))
            following.extend([(lo+mn, hi+mx), (lo-mx, hi-mn)])
        levels.append(layer)
        blocks = following
        maxima.append(max(abs(v) for pair in blocks for v in pair))
        check(maxima[-1] < 32768, ("i16", depth))
    check(maxima[-1] < 8*Q, "native output contract")
    return levels, blocks, maxima


def witness(levels, index, target):
    coeffs = [None] * N

    def fill(depth, i, value):
        if depth == 0:
            check(coeffs[i] is None and abs(value) < Q, ("leaf", i, value))
            coeffs[i] = value
            return
        w = N >> depth
        lo, hi, mn, mx, ymin, ymax = levels[depth-1][i // (2*w)]
        a = i & ~w
        sign = 1 if a == i else -1
        for t, y in [(mn, ymin), (mx, ymax)]:
            x = value - sign*t
            if lo <= x <= hi:
                fill(depth-1, a, x)
                fill(depth-1, a+w, y)
                return
        raise ValueError(("unreachable", depth, i, value))

    fill(7, index, target)
    return [0 if x is None else x for x in coeffs]


def forward(coeffs, products):
    out = coeffs.copy()
    k = 1
    for w in (128, 64, 32, 16, 8, 4, 2):
        for base in range(0, N, 2*w):
            for j in range(base, base+w):
                x, t = out[j], products[k](out[j+w])
                out[j], out[j+w] = x+t, x-t
            k += 1
    return out


def verify(lib, name):
    mont = name == "montgomery"
    levels, blocks, maxima = intervals(mont)
    check(maxima == EXPECTED[name], ("bound changed", name, maxima))
    products = [None] + [multiplier(k, mont) for k in range(1,128)]
    digest = hashlib.sha256()
    count = 0
    f = lib.forward_ntt
    f.restype = ctypes.c_int
    f.argtypes = [ctypes.POINTER(ctypes.c_int16)]
    for i in range(N):
        for end in blocks[i//2]:
            a = witness(levels, i, end)
            out = forward(a, products)
            check(out[i] == end, (name, i, end, out[i]))
            digest.update(struct.pack("<256h", *a))
            poly = (ctypes.c_int16 * N)(*a)
            check(f(poly) == 0 and list(poly) == out, ("SIMD", name, i, end))
            count += 1
    check(count == 512, "incomplete endpoint set")
    return {"layer_abs_max": maxima, "compiled_endpoints": count,
            "witness_sha256": digest.hexdigest(), "endpoints_by_pair": blocks}
