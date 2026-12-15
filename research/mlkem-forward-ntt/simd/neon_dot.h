/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_NEON_DOT_H
#define QPN_NEON_DOT_H
/* Eight independent quadratic residues. Deinterleave once at the load.
 * All products widen before addition. The rank-four limit is 1073479680.
 * Keep both halves in registers until the final Montgomery reduction. */
typedef struct {
    int32x4_t lo, hi;
} qpn_neon_pair;

static inline qpn_neon_pair qpn_mac(qpn_neon_pair sum, int16x8_t a, int16x8_t b)
{
    sum.lo = vmlal_s16(sum.lo, vget_low_s16(a), vget_low_s16(b));
    sum.hi = vmlal_high_s16(sum.hi, a, b);
    return sum;
}

static inline int16x8_t qpn_narrow(qpn_neon_pair value)
{
    int16x8_t a = vreinterpretq_s16_s32(value.lo);
    int16x8_t b = vreinterpretq_s16_s32(value.hi);
    int16x8_t m = vmulq_n_s16(vuzp1q_s16(a, b), -3327);
    int16x8_t hi = vuzp2q_s16(a, b);
    /* 3329 * m always fits in 31 signed bits. The doubling high multiply
     * cannot saturate, and one arithmetic shift restores the high half. */
    return vsubq_s16(hi, vshrq_n_s16(vqdmulhq_n_s16(m, 3329), 1));
}

static inline __attribute__((always_inline)) void qpn_neon_dot(
    int16_t out[256], const int16_t *a, const int16_t *b,
    const int16_t *cached, unsigned rank)
{
    for (unsigned i = 0; i < 256; i += 16) {
        qpn_neon_pair even = {vdupq_n_s32(0), vdupq_n_s32(0)};
        qpn_neon_pair odd = even;
        for (unsigned j = 0; j < rank; ++j) {
            unsigned pos = i + 256 * j;
            qpn_step(7, rank, pos, pos / 2);
            int16x8x2_t x = vld2q_s16(a + pos);
            int16x8x2_t y = vld2q_s16(b + pos);
            int16x8_t z = vld1q_s16(cached + pos / 2);
            even = qpn_mac(even, x.val[0], y.val[0]);
            odd = qpn_mac(odd, x.val[0], y.val[1]);
            even = qpn_mac(even, x.val[1], z);
            odd = qpn_mac(odd, x.val[1], y.val[0]);
        }
        int16x8x2_t pair;
        pair.val[0] = qpn_narrow(even);
        pair.val[1] = qpn_narrow(odd);
        vst2q_s16(out + i, pair);
    }
}

void qpn_dot(int16_t out[256], const int16_t *a, const int16_t *b,
             const int16_t *cached, unsigned rank)
{
    /* Public ML-KEM parameter only. Fix the inner trip count before each tile. */
    switch (rank) {
    case 2: qpn_neon_dot(out, a, b, cached, 2); break;
    case 3: qpn_neon_dot(out, a, b, cached, 3); break;
    case 4: qpn_neon_dot(out, a, b, cached, 4); break;
    default: __builtin_trap();
    }
}
#endif
