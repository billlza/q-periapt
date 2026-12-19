// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Private fixed-peer arithmetic. The public lift, twist policy, small-order
//! check, ordinary X25519 and Full table all stay with their usual providers.
//! Use radix 2^51 throughout. Only the final Montgomery u leaves this module.

use super::{EdwardsPoint, Error, MontgomeryPoint, Zeroizing};
use curve25519_dalek::{constants::EIGHT_TORSION, scalar::clamp_integer};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

const MASK: u64 = (1 << 51) - 1;
const ZERO: F = F([0; 5]);
const ONE: F = F([1, 0, 0, 0, 0]);
// (p + 1) / 2 = 2^254 - 9.
const HALF: F = F([MASK - 8, MASK, MASK, MASK, MASK >> 1]);
// -2 * 121665 / 121666 in GF(2^255-19).
const TWO_D: F = F([
    1859910466990425,
    932731440258426,
    1072319116312658,
    1815898335770999,
    633789495995903,
]);

#[derive(Clone, Copy)]
struct F([u64; 5]);

impl Zeroize for F {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl F {
    // A tight limb is < B + 8192 for B = 2^51. Sums and differences
    // consume tight values only. Subtract with a 2p bias, whose least
    // limb is 2B-38. Both operations yield loose limbs < 4B.
    #[inline(always)]
    fn add(self, rhs: F) -> F {
        let mut out = ZERO;
        for ((z, x), y) in out.0.iter_mut().zip(self.0).zip(rhs.0) {
            debug_assert!(x <= MASK + 8192 && y <= MASK + 8192);
            *z = (u128::from(x) + u128::from(y)) as u64;
        }
        out
    }

    #[inline(always)]
    fn sub(self, rhs: F) -> F {
        let mut out = ZERO;
        for (i, ((z, x), y)) in out.0.iter_mut().zip(self.0).zip(rhs.0).enumerate() {
            debug_assert!(x <= MASK + 8192 && y <= MASK + 8192);
            let bias = if i == 0 { 2 * MASK - 36 } else { 2 * MASK };
            // Only the extra 2^64 is lost on narrowing.
            *z = ((1u128 << 64) + u128::from(x) + u128::from(bias) - u128::from(y)) as u64;
        }
        out
    }

    // Only the doubling formula needs a difference of loose values.
    // The left operand is at most twice a tight limb. The right is a
    // sum or biased difference of tight limbs, at most 3*MASK + 8192.
    // Bias by 4p. Each result lies in [0, 8B), ready for multiplication.
    #[inline(always)]
    fn sub_for_double(self, rhs: F) -> F {
        let mut out = ZERO;
        for (i, ((z, x), y)) in out.0.iter_mut().zip(self.0).zip(rhs.0).enumerate() {
            debug_assert!(x <= 2 * (MASK + 8192) && y <= 3 * MASK + 8192);
            let bias = if i == 0 { 4 * MASK - 72 } else { 4 * MASK };
            *z = ((1u128 << 64) + u128::from(x) + u128::from(bias) - u128::from(y)) as u64;
        }
        out
    }

    #[inline(always)]
    fn limbs(self) -> [u128; 5] {
        self.0.map(|x| {
            debug_assert!(x < 1 << 54);
            u128::from(x & ((1 << 54) - 1))
        })
    }

    // With 54-bit inputs each convolution is < 77*2^108. The
    // last column has weight 5, so its carry is < 321B. Folding
    // that carry into limb zero adds at most 6100 to limb one.
    #[inline(always)]
    fn reduce([a, b, c, d, e]: [u128; 5]) -> F {
        let b = b + (a >> 51);
        let c = c + (b >> 51);
        let d = d + (c >> 51);
        let e = e + (d >> 51);
        let a = (a & u128::from(MASK)) + 19 * (e >> 51);
        F([
            (a as u64) & MASK,
            (u128::from((b as u64) & MASK) + (a >> 51)) as u64,
            (c as u64) & MASK,
            (d as u64) & MASK,
            (e as u64) & MASK,
        ])
    }

    #[inline(always)]
    fn mul(self, rhs: F) -> F {
        let [a, b, c, d, e] = self.limbs();
        let [f, g, h, i, j] = rhs.limbs();
        let (g19, h19, i19, j19) = (19 * g, 19 * h, 19 * i, 19 * j);
        Self::reduce([
            a * f + b * j19 + c * i19 + d * h19 + e * g19,
            a * g + b * f + c * j19 + d * i19 + e * h19,
            a * h + b * g + c * f + d * j19 + e * i19,
            a * i + b * h + c * g + d * f + e * j19,
            a * j + b * i + c * h + d * g + e * f,
        ])
    }

    #[inline(always)]
    fn square(self) -> F {
        let [a, b, c, d, e] = self.limbs();
        // Scale single limbs before the wide products. Even 38 times a
        // masked limb fits in 60 bits. The five column bounds are unchanged.
        let (a2, b2, d19, e19) = (2 * a, 2 * b, 19 * d, 19 * e);
        Self::reduce([
            a * a + b2 * e19 + (2 * c) * d19,
            a2 * b + (2 * c) * e19 + d * d19,
            a2 * c + b * b + (2 * d) * e19,
            a2 * d + b2 * c + e * e19,
            a2 * e + b2 * d + c * c,
        ])
    }

    fn squares(mut self, count: usize) -> F {
        for _ in 0..count {
            self = self.square();
        }
        self
    }

    // Fixed chain for p-2. Zero maps to zero, including at the identity.
    fn inverse(self) -> F {
        let z2 = self.square();
        let z9 = z2.squares(2).mul(self);
        let z11 = z9.mul(z2);
        let p5 = z11.square().mul(z9);
        let p10 = p5.squares(5).mul(p5);
        let p20 = p10.squares(10).mul(p10);
        let p40 = p20.squares(20).mul(p20);
        let p50 = p40.squares(10).mul(p10);
        let p100 = p50.squares(50).mul(p50);
        let p200 = p100.squares(100).mul(p100);
        p200.squares(50).mul(p50).squares(5).mul(z11)
    }

    fn from_y(bytes: [u8; 32]) -> F {
        let mut words = [0u64; 4];
        for (slot, word) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *slot = u64::from_le_bytes(*word);
        }
        let [a, b, c, d] = words;
        F([
            a & MASK,
            ((a >> 51) | (b << 13)) & MASK,
            ((b >> 38) | (c << 26)) & MASK,
            ((c >> 25) | (d << 39)) & MASK,
            (d >> 12) & MASK,
        ])
    }

    fn bytes(self) -> [u8; 32] {
        // A product has slack only in limb one. Adding 19 produces
        // a top carry exactly when the represented value is >= p.
        let limbs = self.limbs();
        let q = limbs.iter().fold(19u128, |k, x| (x + k) >> 51);
        let mut carry = 19 * q;
        let [a, b, c, d, e] = limbs.map(|x| {
            let v = x + carry;
            carry = v >> 51;
            v as u64 & MASK
        });
        let words = [
            a | (b << 51),
            (b >> 13) | (c << 38),
            (c >> 26) | (d << 25),
            (d >> 39) | (e << 12),
        ];
        let mut out = [0u8; 32];
        for (slot, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            slot.copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn assign(&mut self, rhs: &F, choice: Choice) {
        for (x, y) in self.0.iter_mut().zip(&rhs.0) {
            x.conditional_assign(y, choice);
        }
    }
}

#[derive(Clone, Copy)]
struct Point {
    x: F,
    y: F,
    z: F,
    t: F,
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

const ID: Point = Point {
    x: ZERO,
    y: ONE,
    z: ONE,
    t: ZERO,
};

impl Point {
    // Read the two public coordinates through stable dalek APIs. With
    // T=(r,0) of order four, r^2=-1 and y(P+T)=r*x(P). Check both
    // the sign and curve equation before constructing a table.
    fn public(p: &EdwardsPoint) -> Result<Self, Error> {
        let inv_r = F([
            1718705420411056,
            234908883556509,
            2233514472574048,
            2117202627021982,
            765476049583133,
        ]);
        let [py, ry] = EdwardsPoint::compress_batch(&[*p, *p + EIGHT_TORSION[2]]);
        let y = F::from_y(py.to_bytes());
        let x = F::from_y(ry.to_bytes()).mul(inv_r);
        let t = x.mul(y);
        let lhs = y.square().sub(x.square()).mul(ONE).sub(ONE);
        if x.bytes()[0] & 1 != py.as_bytes()[31] >> 7
            || lhs.mul(ONE.add(ONE)).bytes() != t.square().mul(TWO_D).bytes()
        {
            return Err(Error::Backend);
        }
        Ok(Self { x, y, z: ONE, t })
    }

    // Projective Niels numerators and their common denominator 2Z.
    fn cached(self) -> (Entry, F) {
        (
            Entry(self.y.sub(self.x), self.y.add(self.x), self.t.mul(TWO_D)),
            self.z.add(self.z),
        )
    }

    fn plus_projective(self, rhs: &(Entry, F)) -> Self {
        self.plus(&rhs.0, self.z.mul(rhs.1))
    }

    // The fourth factor D is Z1 * (2Z2) during setup. Dividing the
    // entire right operand by 2Z2 makes D = Z1 for a table lookup.
    // All four output coordinates then share the same scale change.
    fn plus(self, rhs: &Entry, d: F) -> Self {
        let a = self.y.sub(self.x).mul(rhs.0);
        let b = self.y.add(self.x).mul(rhs.1);
        let c = self.t.mul(rhs.2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    // The public counts are 13 during setup and 4 between columns.
    // With XY = ZT and Y²-X² = Z²+dT², the four factors in complete
    // self-addition are 2E, 2F, 2G, 2H. Drop the common scale factor.
    // Only the last step needs T for a subsequent addition or cache.
    fn doubles(self, count: usize) -> Self {
        let (mut x, mut y, mut z, mut t) = (self.x, self.y, self.z, self.t);
        for round in 1..=count {
            let xx = x.square();
            let yy = y.square();
            let zz = z.square();
            let h = xx.add(yy);
            let g = yy.sub(xx);
            let e = x.add(y).square().sub_for_double(h);
            let f = zz.add(zz).sub_for_double(g);
            x = e.mul(f);
            y = g.mul(h);
            z = f.mul(g);
            if round == count {
                t = e.mul(h);
            }
        }
        Self { x, y, z, t }
    }

    fn montgomery(self) -> MontgomeryPoint {
        MontgomeryPoint(self.z.add(self.y).mul(self.z.sub(self.y).inverse()).bytes())
    }
}

// After setup the fields are (y-x)/2, (y+x)/2 and dxy. The first
// two can be loose: selection and sign only mask or swap their limbs
// before multiplication. Negation consumes the tight third field.
#[derive(Clone, Copy)]
pub(crate) struct Entry(F, F, F);

impl Zeroize for Entry {
    fn zeroize(&mut self) {
        self.0.zeroize();
        self.1.zeroize();
        self.2.zeroize();
    }
}

impl Entry {
    // Exactly one of the identity and eight public multiples matches.
    // OR each masked candidate into a zero accumulator. No limb depends
    // on the previous candidate except through the reduction.
    #[inline(always)]
    fn include(&mut self, rhs: &Self, choice: Choice) {
        let mask = u64::conditional_select(&0, &u64::MAX, choice);
        let merge = |out: &mut F, src: &F| {
            for (dst, word) in out.0.iter_mut().zip(src.0) {
                *dst |= word & mask;
            }
        };
        merge(&mut self.0, &rhs.0);
        merge(&mut self.1, &rhs.1);
        merge(&mut self.2, &rhs.2);
    }

    fn negate_if(&mut self, choice: Choice) {
        for (a, b) in self.0 .0.iter_mut().zip(&mut self.1 .0) {
            u64::conditional_swap(a, b, choice);
        }
        let neg = ZERO.sub(self.2);
        self.2.assign(&neg, choice);
    }
}

const ROWS: usize = 16;
const STRIDE: usize = 64 / ROWS;
pub(crate) type CompactRows = [Entry; ROWS * 8];
pub(super) struct CompactTable(Box<CompactRows>);

impl CompactTable {
    pub(super) fn create(point: &EdwardsPoint) -> Result<Self, Error> {
        // Append public multiples directly to their final allocation.
        // Avoid materializing a whole row in the caller's stack frame.
        let mut points = Vec::new();
        points
            .try_reserve_exact(ROWS * 8)
            .map_err(|_| Error::ResourceLimit)?;
        // The third slot holds 2Z until the reverse pass. Only the
        // exclusive prefix products require an extra allocation.
        let mut prefixes = Vec::new();
        prefixes
            .try_reserve_exact(ROWS * 8)
            .map_err(|_| Error::ResourceLimit)?;
        let mut product = ONE;
        let mut base = Point::public(point)?;
        for i in 0..ROWS {
            let mut multiple = base;
            let step = base.cached();
            for j in 0..8 {
                if j != 0 {
                    multiple = multiple.plus_projective(&step);
                }
                let scale = multiple.z.add(multiple.z);
                points.push(Entry(multiple.x, multiple.y, scale));
                prefixes.push(product);
                product = product.mul(scale);
            }
            if i + 1 < ROWS {
                // Start at 8B, then double 13 times to obtain 16^4 B.
                base = multiple.doubles(4 * STRIDE - 3);
            }
        }
        // In reverse, reciprocal is the inverse of the product through
        // the current entry. One inversion covers all 128 public points.
        let mut reciprocal = product.inverse();
        let four_d = TWO_D.add(TWO_D);
        for (entry, prefix) in points.iter_mut().zip(prefixes).rev() {
            let factor = reciprocal.mul(prefix);
            reciprocal = reciprocal.mul(entry.2);
            // X/(2Z) = x/2 and Y/(2Z) = y/2. Recover dxy without
            // storing either 2dT or a second array of denominators.
            let x = entry.0.mul(factor);
            let y = entry.1.mul(factor);
            *entry = Entry(y.sub(x), y.add(x), x.mul(y).mul(four_d));
        }
        if reciprocal.bytes() != ONE.bytes() {
            return Err(Error::Backend);
        }
        Ok(Self(points.try_into().map_err(|_| Error::Backend)?))
    }

    fn rows(&self) -> &[[Entry; 8]] {
        self.0.as_chunks::<8>().0
    }

    pub(super) fn mul_base_clamped(&self, scalar: [u8; 32]) -> MontgomeryPoint {
        // Decompose the clamped *integer*, without reduction mod l.
        // Digits 0..62 are in [-8,7]. Clamping caps the last nibble
        // at 7, so the top digit plus carry is at most +8.
        let clamped = Zeroizing::new(clamp_integer(scalar));
        let mut digits = Zeroizing::new([0u8; 64]);
        let mut carry = 0u8;
        for (i, (digit, byte)) in digits
            .iter_mut()
            .zip(clamped.iter().flat_map(|&x| [x & 15, x >> 4]))
            .enumerate()
        {
            let d = byte + carry;
            carry = if i < 63 { (d + 8) >> 4 } else { 0 };
            *digit = d.wrapping_sub(carry << 4);
        }

        // Horner evaluation by column combines all 64 digits with
        // 12 doublings. Only the public column selects a position.
        // Scan all eight entries even for zero and select the sign
        // with subtle. Never index the table by a scalar digit.
        let mut sum = Zeroizing::new(ID);
        for col in (0..STRIDE).rev() {
            if col + 1 < STRIDE {
                *sum = sum.doubles(4);
            }
            let column = digits.iter().skip(col).step_by(STRIDE);
            for (row, &digit) in self.rows().iter().zip(column) {
                let sign = digit >> 7;
                let magnitude = (digit ^ 0u8.wrapping_sub(sign)).wrapping_add(sign);
                let mut selected = Zeroizing::new(Entry(ZERO, ZERO, ZERO));
                let identity = Entry(HALF, HALF, ZERO);
                selected.include(&identity, 0u8.ct_eq(&magnitude));
                for (i, entry) in (1u8..=8).zip(row) {
                    selected.include(entry, i.ct_eq(&magnitude));
                }
                selected.negate_if(sign.into());
                *sum = sum.plus(&selected, sum.z);
            }
        }
        sum.montgomery()
    }
}

#[test]
fn compact_square_matches_product_at_limb_boundaries() {
    let mut seed = 0x6a09_e667_f3bc_c908u64;
    for i in 0..4096 {
        let limbs = std::array::from_fn(|j| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let max = (1u64 << 54) - 1;
            if i < 32 {
                if i & (1 << j) == 0 {
                    0
                } else {
                    max
                }
            } else {
                seed & max
            }
        });
        let x = F(limbs);
        assert_eq!(x.square().0, x.mul(x).0);
    }
}

#[test]
fn compact_doublings_match_complete_addition() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

    for torsion in EIGHT_TORSION {
        for p in [torsion, ED25519_BASEPOINT_POINT + torsion] {
            let start = Point::public(&p).expect("public point");
            for count in [0, 1, 4, 13] {
                let mut expected = start;
                for _ in 0..count {
                    expected = expected.plus_projective(&expected.cached());
                }
                let actual = start.doubles(count);
                assert_ne!(actual.z.bytes(), [0; 32]);
                assert_ne!(expected.z.bytes(), [0; 32]);
                for (a, b) in [
                    (actual.x, expected.x),
                    (actual.y, expected.y),
                    (actual.t, expected.t),
                ] {
                    assert_eq!(a.mul(expected.z).bytes(), b.mul(actual.z).bytes());
                }
            }
        }
    }
}

#[test]
fn compact_rows_match_repeated_addition() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

    assert_eq!(std::mem::size_of::<CompactRows>(), 15_360);
    assert_eq!(std::mem::size_of::<[F; ROWS * 8]>(), 5_120);
    assert_eq!(HALF.add(HALF).mul(ONE).bytes(), ONE.bytes());
    for torsion in EIGHT_TORSION {
        for point in [torsion, ED25519_BASEPOINT_POINT + torsion] {
            let table = CompactTable::create(&point).expect("compact rows");
            let mut base = point;
            assert_eq!(table.rows().len(), ROWS);
            for row in table.rows() {
                let mut expected = base;
                for entry in row {
                    let actual = ID.plus(entry, ID.z);
                    let affine = Point::public(&expected).expect("public point");
                    let dxy = affine.t.mul(TWO_D).mul(HALF);
                    let mixed = entry.2;
                    assert_eq!(mixed.bytes(), dxy.bytes());
                    for value in [entry.0, entry.1] {
                        assert!(value.0.iter().all(|&limb| limb < 1 << 53));
                    }
                    assert!(mixed.0.iter().all(|&limb| limb <= MASK + 8192));
                    assert_ne!(actual.z.bytes(), [0; 32]);
                    assert_eq!(actual.x.bytes(), affine.x.mul(actual.z).bytes());
                    assert_eq!(actual.y.bytes(), affine.y.mul(actual.z).bytes());
                    assert_eq!(actual.t.bytes(), affine.t.mul(actual.z).bytes());
                    let mut negated = *entry;
                    negated.negate_if(Choice::from(1));
                    let negative = ID.plus(&negated, ID.z);
                    assert_ne!(negative.z.bytes(), [0; 32]);
                    assert_eq!(
                        negative.x.bytes(),
                        ZERO.sub(affine.x).mul(negative.z).bytes()
                    );
                    assert_eq!(negative.y.bytes(), affine.y.mul(negative.z).bytes());
                    assert_eq!(
                        negative.t.bytes(),
                        ZERO.sub(affine.t).mul(negative.z).bytes()
                    );
                    expected += base;
                }
                for _ in 0..4 * STRIDE {
                    base += base;
                }
            }
            for scalar in [[0; 32], [0x78; 32], [0x88; 32], [0xff; 32]] {
                assert_eq!(
                    table.mul_base_clamped(scalar),
                    point.mul_clamped(scalar).to_montgomery()
                );
            }
        }
    }
}
