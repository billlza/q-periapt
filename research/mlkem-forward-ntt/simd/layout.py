# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Emit fixed SIMD shuffle indices and Montgomery constants into the build directory."""

Q, R = 3329, 65536


def center(x, m):
    return (x + m // 2) % m - m // 2


def pair(root):
    z = center(root * R, Q)
    return z, center(z * pow(Q, -1, R), R)


def generate(lanes, *, chained=False):
    if lanes not in (8, 16, 32):
        raise ValueError("unexpected lane count")
    if chained and lanes != 32:
        raise ValueError("chained tiles require AVX-512BW")
    lines = [f"#if LANES != {lanes}", '#error "wrong SIMD layout"', "#endif"]
    # All chained shuffles have exactly one output lane per input lane
    # and select nonnegative indices from the concatenation of two inputs.
    # GCC's vector-mask form therefore uses exactly the same indices.
    op = "__builtin_shufflevector"
    if chained:
        op = "QPN_CHAINED_SHUFFLE"
        lines.extend([
            "#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 12",
            "#define QPN_CHAINED_SHUFFLE(x,y,...) __builtin_shuffle((x),(y),((__typeof__(x)){__VA_ARGS__}))",
            "#else",
            "#define QPN_CHAINED_SHUFFLE(x,y,...) __builtin_shufflevector((x),(y),__VA_ARGS__)",
            "#endif",
        ])
    roots = [pow(17, int(f"{k:07b}"[::-1], 2), Q) for k in range(128)]

    def table(name, values):
        for suffix, entries in zip(("z", "c"), zip(*(pair(r) for r in values))):
            numbers = ", ".join(map(str, entries))
            lines.append(f"static const int16_t {name}_{suffix}[128] = {{{numbers}}};")

    def shuffle(name, indices):
        mask = ", ".join(map(str, indices))
        lines.append(f"#define {name}(a,b) {op}((a),(b),{mask})")

    table("wide", roots)
    table("cache", [sign * w for w in roots[64:] for sign in (1, -1)])
    shuffle("ODD", range(1, 2 * lanes, 2))
    # Pack the two butterfly sides in coefficient order, then undo that
    # permutation. Each 2*lanes tile consumes exactly lanes multipliers.
    widths = []
    w = 2
    while w < lanes:
        widths.append(w)
        left = [i for i in range(2 * lanes) if not i & w]
        right = [i + w for i in left]
        inverse = [(left + right).index(i) for i in range(2 * lanes)]
        shuffle(f"LEFT_{w}", left)
        shuffle(f"RIGHT_{w}", right)
        shuffle(f"FIRST_{w}", inverse[:lanes])
        shuffle(f"SECOND_{w}", inverse[lanes:])
        table(f"fw{w}", [roots[128 // w + i // w] for i in range(128)])
        table(f"iv{w}", [roots[256 // w - 1 - i // w] for i in range(128)])
        w *= 2
    if chained:
        # A dword holds two adjacent coefficients. Keep the butterfly results
        # packed until the next stage, then restore natural order only once.
        def permute(name, order, wanted):
            indices = [order.index(i) for i in wanted]
            if sorted(indices) != list(range(64)) or any(
                    i % 2 or j != i + 1 for i, j in zip(indices[::2], indices[1::2])):
                raise ValueError("invalid pair shuffle")
            for side, group in zip(("A", "B"), (indices[:32], indices[32:])):
                mask = ", ".join(str(i // 2) for i in group[::2])
                lines.append(f"#define {name}_{side}(a,b) "
                             f"((vec){op}((acc)(a),(acc)(b),{mask}))")

        natural = list(range(64))
        for direction, steps in (("FW", reversed(widths)), ("IV", widths)):
            order = natural
            for w in steps:
                left = [i for i in natural if not i & w]
                packed = left + [i + w for i in left]
                permute(f"{direction}_{w}", order, packed)
                order = packed
            permute(f"{direction}_END", order, natural)
    lines.append("#define FORWARD_TILE " + " ".join(f"FORWARD({w});" for w in reversed(widths)))
    lines.append("#define INVERSE_TILE " + " ".join(f"INVERSE({w});" for w in widths))
    return "\n".join(lines) + "\n"
