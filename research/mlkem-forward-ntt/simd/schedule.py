# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the public butterfly and polynomial traversal against a fixed schedule."""
import ctypes as ct
import hashlib
import struct


def step(kind, width, offset, index):
    return (kind << 28) | (width << 20) | (offset << 10) | index


def transform(lanes, inverse):
    widths = [2, 4, 8, 16, 32, 64, 128]
    wide = [w for w in widths if w >= lanes]
    small = [w for w in widths if w < lanes]
    if not inverse:
        wide.reverse()
        small.reverse()
    outer = []
    for w in wide:
        for i in range(0, 256, lanes):
            if i & w:
                continue
            group = i // (2 * w)
            k = 256 // w - 1 - group if inverse else 128 // w + group
            outer.append(step(3 if inverse else 1, w, i, k))
    inner = []
    for off in range(0, 128, lanes):
        if inverse:
            inner.append(step(5, 0, off*2, off*2+lanes))
        inner.extend(step(4 if inverse else 2, w, 2*off, off) for w in small)
    return inner + outer if inverse else outer + inner


def verify(lib, lanes):
    lib.qpn_begin.argtypes = []
    lib.qpn_begin.restype = None
    lib.qpn_finish.argtypes = [ct.POINTER(ct.c_uint32)]
    lib.qpn_finish.restype = ct.c_uint
    buf = (ct.c_uint32 * 512)()
    report = {}
    patterns = {}

    def check(label, expected, function, *args):
        # Snapshot the first polynomial read, before any in-place update.
        # Cache and dot take a separate output buffer as argument zero.
        source = args[1] if label == "cache" or label.startswith("rank_") else args[0]
        patterns.setdefault(label, set()).add(tuple(source[:256]))
        lib.qpn_begin()
        function(*args)
        n = lib.qpn_finish(buf)
        if n == 0 or list(buf[:n]) != expected:
            raise ValueError(f"unexpected public schedule for {label}")
        report[label] = {"steps": n, "sha256": hashlib.sha256(
            struct.pack(f"<{n}I", *expected)).hexdigest()}

    for value in (0, 1, 3328):
        inputs = [(value + i*value) % 3329 for i in range(1024)]
        a = (ct.c_int16*1024)(*inputs)
        b = (ct.c_int16*1024)(*((value - i*value) % 3329 for i in range(1024)))
        c = (ct.c_int16*512)()
        out = (ct.c_int16*256)()
        check("forward", transform(lanes, False), lib.forward_ntt, a)
        check("inverse", transform(lanes, True), lib.qpn_inverse, a)
        a[:256] = inputs[:256]
        check("cache", [step(6, lanes, 2*i, i) for i in range(0, 128, lanes)],
              lib.qpn_cache, c, b)
        if lanes == 8:
            for name, code, func in (("canonical", 8, lib.qpn_canonical),
                                     ("tomont", 9, lib.qpn_tomont)):
                poly = (ct.c_int16*256)(*inputs[:256])
                check(name, [step(code, lanes, i, 0) for i in range(0, 256, lanes)], func, poly)
        stride = 16 if lanes == 8 else lanes
        for k in (2, 3, 4):
            expected = [step(7, k, i + j*256, (i+j*256)//2)
                        for i in range(0, 256, stride) for j in range(k)]
            check(f"rank_{k}", expected, lib.qpn_dot, out, a, b, c, k)
    for name, values in patterns.items():
        if len(values) != 3:
            raise ValueError(f"repeated public input for {name}")
        report[name]["distinct_inputs"] = len(values)
    return {"public_patterns": 3, "schedules": report}
