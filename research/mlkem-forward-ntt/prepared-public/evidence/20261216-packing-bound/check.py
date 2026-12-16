"""Integer-only bounds on signed-input ML-KEM compression."""
q = 3329
for width, s, a, bits in ((4, 29, 161271, 32), (5, 29, 161271, 32),
                          (10, 37, 41285357, 64), (11, 37, 41285357, 64)):
    e = a*q - (1 << s)
    left = 2 * 32768 * (1 << width) * abs(e)
    if not (0 < width < s <= bits and left < (1 << s)):
        raise ValueError("rounding bound")
    shift = s - width
    modulus = 1 << bits
    for x in range(-32768, 32768):
        rounded = ((a*x + (1 << (shift-1))) % modulus) >> shift
        oracle = (((x % q) << width) + q//2) // q
        if (rounded - oracle) % (1 << width):
            raise ValueError((width, x))
    print(width, s, a, e, left, 1 << s, 65536)
