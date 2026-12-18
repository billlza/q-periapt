# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Emit fixed SIMD shuffle indices and Montgomery constants into the build directory."""

Q, R = 3329, 65536


def center(x, m):
    return (x + m // 2) % m - m // 2


def pair(root):
    z = center(root * R, Q)
    return z, center(z * pow(Q, -1, R), R)


def generate(lanes):
    if lanes not in (8, 16, 32):
        raise ValueError("unexpected lane count")
    lines = [f"#if LANES != {lanes}", '#error "wrong SIMD layout"', "#endif"]
    roots = [pow(17, int(f"{k:07b}"[::-1], 2), Q) for k in range(128)]

    def table(name, values):
        for suffix, entries in zip(("z", "c"), zip(*(pair(r) for r in values))):
            numbers = ", ".join(map(str, entries))
            lines.append(f"static const int16_t {name}_{suffix}[128] = {{{numbers}}};")

    def shuffle(name, indices):
        mask = ", ".join(map(str, indices))
        lines.append(f"#define {name}(a,b) __builtin_shufflevector((a),(b),{mask})")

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
    lines.append("#define FORWARD_TILE " + " ".join(f"FORWARD({w});" for w in reversed(widths)))
    lines.append("#define INVERSE_TILE " + " ".join(f"INVERSE({w});" for w in widths))
    return "\n".join(lines) + "\n"
