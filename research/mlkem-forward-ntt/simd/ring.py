# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Independent negacyclic convolution for the full arithmetic composition."""
import ctypes as ct
import random


def verify(lib):
    q = 3329
    rng = random.Random(3329256)
    poly = ct.c_int16 * 256
    ptr = ct.POINTER(ct.c_int16)
    for rank in (2, 3, 4):
        for case in range(12):
            a = (ct.c_int16 * (rank*256))()
            b = (ct.c_int16 * (rank*256))()
            cache = (ct.c_int16 * (rank*128))()
            expected = [0]*256
            for j in range(rank):
                if case == 0:
                    x, y = [0]*255+[3328], [0, 1]+[0]*254
                elif case == 1:
                    x, y = [-3328, 3328]*128, [3328]*256
                else:
                    x, y = ([rng.randrange(1-q, q) for _ in range(256)] for _ in range(2))
                u, v = poly(*x), poly(*y)
                if lib.forward_ntt(u) or lib.forward_ntt(v):
                    raise ValueError("forward transform failed")
                a[256*j:256*j+256] = [n % q for n in u]
                b[256*j:256*j+256] = list(v)
                lib.qpn_cache(ct.cast(ct.byref(cache, 256*j), ptr), v)
                # The high half enters with a minus sign because X^256 = -1.
                for i, xi in enumerate(x):
                    for k, yk in enumerate(y):
                        expected[(i+k) % 256] += xi * (yk if i+k < 256 else -yk)
            actual = poly()
            lib.qpn_dot(actual, a, b, cache, rank)
            lib.qpn_inverse(actual)
            if any((x-y) % q for x, y in zip(expected, actual)):
                raise ValueError(f"negacyclic convolution rank {rank} case {case}")
    return 36
