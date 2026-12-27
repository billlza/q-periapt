"""Check the conservative integer bounds and field constants for Compact."""
import hashlib
from pathlib import Path
import sys

SOURCE = "9c03af35f15df73c5e0eb791eeff75af814a77941528054649b4edd5d0819863"
B = 1 << 51
P = B**5 - 19
TIGHT = B - 1 + 8192
U64 = (1 << 64) - 1
U128 = (1 << 128) - 1


def require(ok, label):
    if not ok:
        raise ValueError(label)


def check(maximum):
    require(0 <= maximum < 1 << 54, "multiplicand width")
    carry = 0
    peak = 0
    for weight in (77, 59, 41, 23, 5):
        total = weight * maximum**2 + carry
        require(total <= U128, "convolution")
        peak = max(peak, total)
        carry = total >> 51
    low = B - 1 + 19 * carry
    require(low <= U128, "carry fold")
    slack = low >> 51
    require(B - 1 + slack <= TIGHT, "tight closure")
    return peak.bit_length(), slack


def run(root):
    file = root / "crates/q-periapt-sdk/src/prepared/compact.rs"
    data = file.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SOURCE, "review changed Compact source")
    # The public coordinate reader masks off the sign bit. Every stored
    # point coordinate is either decoded or a product. The public
    # denominators 2Z and Y+/-X are loose, prefix products, reciprocals
    # and installed fields are tight. In plus(), d is either a product
    # during setup or the tight Z coordinate during evaluation.
    # Conditional negation of the third field produces a loose value.
    require(2 * B - 38 >= TIGHT, "subtraction lower bound")
    loose = max(2 * TIGHT, TIGHT + 2 * B - 2)
    require(loose < 4 * B and loose <= U64, "loose bound")
    require(2 * TIGHT <= loose, "normalization denominator")
    half = (B-9) + sum((B-1)*B**i for i in (1,2,3)) + (B//2-1)*B**4
    require(2 * half == P + 1, "normalized identity")
    require(b"F([MASK - 8, MASK, MASK, MASK, MASK >> 1])" in data, "half limbs")
    require((1 << 64) + loose <= U128, "biased subtraction")
    require(2 * TIGHT <= U64, "addition")
    # In doubles(), xx, yy, zz and the fourth square are tight.
    # E subtracts H=xx+yy. F subtracts G=yy-xx with its 2p bias.
    # The left operands are a square and a doubled square.
    require(loose == 3 * (B - 1) + 8192, "double right bound")
    require(4 * B - 76 >= loose, "double subtraction lower bound")
    double = 2 * TIGHT + 4 * (B - 1)
    require(double < 8 * B and double <= U64, "double loose bound")
    require((1 << 64) + double <= U128, "double biased subtraction")
    print("doubling", double, "product bits and slack", check(double))
    print("bounds", TIGHT, loose, "product bits and slack", check(loose), check((1 << 54) - 1))
    try:
        check(1 << 54)
    except ValueError:
        pass
    else:
        raise ValueError("missing domain check")
    # In a product only the second limb can exceed B-1. Therefore
    # x+19 has at most one top carry, and the second pass subtracts p
    # exactly when x>=p, dropping that carry at bit 255.
    require(B**5 - 1 + B * 8192 < 2 * P, "canonical encoding")
    for value in (0, 1, P - 1, P, P + 1, B**5 - 1 + B * 8192):
        q = (value + 19) >> 255
        require((value + q * 19) % B**5 == value % P, "canonical boundary")
    d2 = -2 * 121665 * pow(121666, -1, P) % P
    inv_r = pow(2, (P - 1) // 4, P)
    for value in (d2, inv_r):
        limbs = [(value >> (51*i)) % B for i in range(5)]
        require(all(str(x).encode() in data for x in limbs), "field constants")
    require(inv_r**2 % P == P - 1, "order four")
    z = 31
    for shifts, extra in ((5, 31), (10, 1023), (20, 2**20-1), (10, 1023),
                          (50, 2**50-1), (100, 2**100-1), (50, 2**50-1), (5, 11)):
        z = (z << shifts) + extra
    require(z == P - 2, "inverse exponent")
    print("PASS Compact source, multiplication bounds, encoding, constants and exponent")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[4]
    if sys.argv[1:] != ["."] or Path.cwd() != root:
        raise SystemExit("run width.py . from the repository root")
    run(root)
