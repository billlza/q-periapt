/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private inverse NTT for the prepared 64-bit portable ML-KEM-768 path.
 * The last layer returns centered or unreduced representatives below
 * 5000 in magnitude. Adding noise (<= 2) and a message (<= 1665)
 * still fits int16_t. The direct encoder accepts all signed inputs.
 */
#ifndef QPN_PEER_INVERSE_H
#define QPN_PEER_INVERSE_H
#include <stdint.h>

/* Centered 2^16 * 17^bitreverse7(i) modulo 3329.
 * The first layer (indices 64..127) includes a factor of 512. */
static const int16_t qpn_peer_root[128] = {
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    1194, 446, 1195, -1154, -1344, -134, 1298, 496,
    -321, 934, 741, -476, 813, 839, 270, 770,
    550, -1144, 846, 1303, 1656, 284, 1373, 340,
    1525, 157, -378, -1078, 960, -1331, 24, 1548,
    -1150, -937, -861, -606, 1077, 1222, -1055, 197,
    443, 277, 1093, -1075, -1402, -546, 1463, -513,
    -842, -1045, 1477, 390, -792, -1149, 646, -1610,
    1297, -1233, 615, 1384, 1133, 1505, 278, 1286,
};

/* For |x| <= 65536 and |z| <= 1664, |a| <= 109051904.
 * t is the centered low word of a / 3329 modulo 65536.
 * |a - 3329*t| <= 218136576. The integral quotient by 65536
 * has magnitude <= 3328, or < 2500 for signed 16-bit x.
 * Both shifts operate on unsigned values. Bias before narrowing. */
static inline int16_t qpn_peer_mont(int32_t x, int16_t z)
{
    const int32_t a = x * z;
    const int32_t t = (int32_t)(((uint32_t)a * 62209u + 32768u) & 65535u) - 32768;
    const uint32_t r = (uint32_t)(a - 3329 * t) + 2147483648u;
    return (int16_t)((int32_t)(r >> 16) - 32768);
}

/* For |x| <= 20000, y is in [14954,54954]. Since
 * 3329*20159 = 2^26+447, the surplus for y = 3329*m+r
 * is <= 16*447 + 3328*20159 < 2^26. */
static inline int16_t qpn_peer_center(int16_t x)
{
    const uint32_t y = (uint32_t)((int32_t)x + 34954);
    const int32_t m = (int32_t)((y * 20159u) >> 26) - 10;
    return (int16_t)((int32_t)x - 3329 * m);
}

/* The low word of x * z * 62209 depends only on each low word.
 * Split off z * 62209 so the low product and x * z are independent.
 * For signed 16-bit x, |x*z| <= 54525952 and |t*q| <= 109084672.
 * The low words cancel. Toggle the sign bit of the unsigned difference
 * to obtain the biased high word and remove the bias before narrowing. */
static inline int16_t qpn_peer_split(int16_t x, int16_t z)
{
    const uint32_t a = (uint32_t)((int32_t)x * z);
    const uint16_t w = (uint16_t)((uint32_t)(uint16_t)z * 62209u);
    const uint16_t m = (uint16_t)((uint32_t)(uint16_t)x * w + 32768u);
    const int16_t t = (int16_t)((int32_t)m - 32768);
    const uint32_t b = (uint32_t)((int32_t)t * 3329);
    return (int16_t)((int32_t)(((a - b) ^ 0x80000000u) >> 16) - 32768);
}

#if defined(QPN_MLKEM_BUILD_PORTABLE) && defined(__linux__) && \
    defined(__x86_64__) && defined(__SSE2__) && \
    defined(__GNUC__) && defined(__OPTIMIZE__) && !defined(__OPTIMIZE_SIZE__)
#define QPN_PEER_SSE2 1
#include <emmintrin.h>

/* Eight exact qpn_peer_split products. With R=65536 and
 * t = signed_low(x*z*(-3327)), x*z and 3329*t have identical low
 * halves. Subtracting their signed high halves gives (x*z-3329*t)/R
 * exactly. All products use the existing centered roots. */
static inline __m128i qpn_peer_eight(__m128i x, __m128i z)
{
    const __m128i w = _mm_mullo_epi16(z, _mm_set1_epi16(-3327));
    const __m128i t = _mm_mullo_epi16(x, w);
    return _mm_sub_epi16(_mm_mulhi_epi16(x, z),
                         _mm_mulhi_epi16(t, _mm_set1_epi16(3329)));
}

/* Same unsigned quotient as qpn_peer_center, shifted by 16 then 10.
 * -30582 is 34954 modulo 65536. No saturation. */
static inline __m128i qpn_peer_center_eight(__m128i x)
{
    const __m128i y = _mm_add_epi16(x, _mm_set1_epi16(-30582));
    const __m128i h = _mm_mulhi_epu16(y, _mm_set1_epi16(20159));
    const __m128i m = _mm_sub_epi16(_mm_srli_epi16(h, 10), _mm_set1_epi16(10));
    return _mm_sub_epi16(x, _mm_mullo_epi16(m, _mm_set1_epi16(3329)));
}

/* Each 16-coefficient block at width 2 or 4 comprises four or two
 * independent groups. Gather all left legs and all right legs, then
 * interleave the results back into the original coefficient order.
 * Forward inputs are CBD2 coefficients. Inverse inputs must satisfy
 * the K=3 dot-product bound below, including the first sum/difference.
 * All loop limits, twiddle addresses and branches are public. */
static inline void qpn_peer_stage_eight(int16_t p[256], unsigned len,
                                        unsigned inverse, unsigned reduce)
{
    for (unsigned base = 0; base < 256; base += (len < 8 ? 16 : 2*len)) {
        const unsigned k = inverse ? 256u/len - 1 - base/(2*len) : 128u/len + base/(2*len);
        const int16_t *roots = inverse ? qpn_peer_root : mlk_zetas;
        const int step = inverse ? -1 : 1;
        const int16_t *t = roots + k;
        __m128i z;
        if (len == 2) {
            z = _mm_set_epi16(t[3*step], t[3*step], t[2*step], t[2*step],
                              t[step], t[step], t[0], t[0]);
        } else if (len == 4) {
            z = _mm_set_epi16(t[step], t[step], t[step], t[step],
                              t[0], t[0], t[0], t[0]);
        } else {
            z = _mm_set1_epi16(t[0]);
        }
        /* Keep the inner loop rolled on GCC. Unrolling the wide stages
         * causes spills in the optimized inverse on baseline x86-64. */
#if !defined(__clang__) && __GNUC__ >= 8
#pragma GCC unroll 1
#endif
        for (unsigned j = 0; j < len; j += 8) {
            int16_t *lo = p + base + j, *hi = lo + (len < 8 ? 8 : len);
            __m128i a, b;
            mlk_memcpy(&a, lo, 16);
            mlk_memcpy(&b, hi, 16);
            if (len < 8) {
                if (len == 2) {
                    a = _mm_shuffle_epi32(a, 0xd8);
                    b = _mm_shuffle_epi32(b, 0xd8);
                }
                const __m128i l = _mm_unpacklo_epi64(a, b);
                b = _mm_unpackhi_epi64(a, b);
                a = l;
            }
            if (inverse) {
                const __m128i sum = _mm_add_epi16(a, b);
                b = qpn_peer_eight(_mm_sub_epi16(b, a), z);
                a = len == 2 ? qpn_peer_eight(sum, _mm_set1_epi16(1441)) :
                    reduce ? qpn_peer_center_eight(sum) : sum;
            } else {
                const __m128i v = qpn_peer_eight(b, z);
                b = _mm_sub_epi16(a, v);
                a = _mm_add_epi16(a, v);
            }
            if (len == 2) {
                const __m128i l = _mm_unpacklo_epi32(a, b);
                b = _mm_unpackhi_epi32(a, b);
                a = l;
            } else if (len == 4) {
                const __m128i l = _mm_unpacklo_epi64(a, b);
                b = _mm_unpackhi_epi64(a, b);
                a = l;
            }
            mlk_memcpy(lo, &a, 16);
            mlk_memcpy(hi, &b, 16);
        }
    }
}
#elif defined(QPN_MLKEM_BUILD_PORTABLE) && defined(__linux__) && \
      defined(__aarch64__) && defined(__ARM_NEON) && defined(MLK_SYS_LITTLE_ENDIAN) && \
      defined(__GNUC__) && defined(__OPTIMIZE__) && !defined(__OPTIMIZE_SIZE__)
#define QPN_PEER_NEON 1
#include <arm_neon.h>

/* R = 65536. The signed products x*z and t*q have identical low
 * halves. Their doubled high halves therefore differ by exactly twice
 * the Montgomery result. Neither SQDMULH saturates (|z|,q < 32768).
 * SHSUB widens before halving and the difference is even. */
static inline int16x8_t qpn_peer_eight(int16x8_t x, int16x8_t z)
{
    /* Both low products are modulo 2^16. Use unsigned intrinsics
     * before reinterpreting the correction as a centered word. */
    const uint16x8_t w = vmulq_n_u16(vreinterpretq_u16_s16(z), 62209u);
    const int16x8_t t = vreinterpretq_s16_u16(vmulq_u16(vreinterpretq_u16_s16(x), w));
    return vhsubq_s16(vqdmulhq_s16(x, z), vqdmulhq_n_s16(t, 3329));
}

/* Rounding x*20159/2^26 gives the same quotient as the scalar
 * implementation for all |x| <= 20000. Exhaustively checked below
 * in the portable peer test. The high multiply discards 15 bits. */
static inline int16x8_t qpn_peer_center_eight(int16x8_t x)
{
    const int16x8_t m = vrshrq_n_s16(vqdmulhq_n_s16(x, 20159), 11);
    return vmlsq_n_s16(x, m, 3329);
}

/* The same public schedule and K=3 bounds as the SSE2 butterflies.
 * Widths two and four unzip consecutive pairs or quads, respectively.
 * Zipping after the butterfly restores the portable order. */
static inline void qpn_peer_stage_eight(int16_t p[256], unsigned len,
                                        unsigned inverse, unsigned reduce)
{
    for (unsigned base = 0; base < 256; base += (len < 8 ? 16 : 2*len)) {
        const unsigned k = inverse ? 256u/len - 1 - base/(2*len) : 128u/len + base/(2*len);
        const int16_t *t = (inverse ? qpn_peer_root : mlk_zetas) + k;
        const int step = inverse ? -1 : 1;
        int16x8_t z;
        if (len == 2) {
            int16x4_t w = vld1_s16(inverse ? t - 3 : t);
            if (inverse) w = vrev64_s16(w);
            const int16x8_t v = vcombine_s16(w, w);
            z = vzip1q_s16(v, v);
        } else if (len == 4) {
            z = vcombine_s16(vdup_n_s16(t[0]), vdup_n_s16(t[step]));
        } else {
            z = vdupq_n_s16(t[0]);
        }
        for (unsigned j = 0; j < len; j += 8) {
            int16_t *lo = p + base + j, *hi = lo + (len < 8 ? 8 : len);
            int16x8_t a = vld1q_s16(lo), b = vld1q_s16(hi);
            if (len == 2) {
                const int32x4_t x = vreinterpretq_s32_s16(a), y = vreinterpretq_s32_s16(b);
                a = vreinterpretq_s16_s32(vuzp1q_s32(x, y));
                b = vreinterpretq_s16_s32(vuzp2q_s32(x, y));
            } else if (len == 4) {
                const int16x8_t x = vcombine_s16(vget_low_s16(a), vget_low_s16(b));
                b = vcombine_s16(vget_high_s16(a), vget_high_s16(b));
                a = x;
            }
            if (inverse) {
                const int16x8_t sum = vaddq_s16(a, b);
                b = qpn_peer_eight(vsubq_s16(b, a), z);
                a = len == 2 ? qpn_peer_eight(sum, vdupq_n_s16(1441)) :
                    reduce ? qpn_peer_center_eight(sum) : sum;
            } else {
                const int16x8_t v = qpn_peer_eight(b, z);
                b = vsubq_s16(a, v);
                a = vaddq_s16(a, v);
            }
            if (len == 2) {
                const int32x4_t x = vreinterpretq_s32_s16(a), y = vreinterpretq_s32_s16(b);
                a = vreinterpretq_s16_s32(vzip1q_s32(x, y));
                b = vreinterpretq_s16_s32(vzip2q_s32(x, y));
            } else if (len == 4) {
                const int16x8_t x = vcombine_s16(vget_low_s16(a), vget_low_s16(b));
                b = vcombine_s16(vget_high_s16(a), vget_high_s16(b));
                a = x;
            }
            vst1q_s16(lo, a);
            vst1q_s16(hi, b);
        }
    }
}
#endif

static inline void qpn_peer_inverse_layer(int16_t p[256], unsigned len, unsigned reduce)
{
    unsigned k = 256u / len;
    for (unsigned base = 0; base < 256; base += 2 * len) {
        const int16_t z = qpn_peer_root[--k];
        for (unsigned j = base; j < base + len; ++j) {
            const int16_t a = p[j], b = p[j + len];
            const int16_t s = (int16_t)(a + b);
            p[j] = reduce ? qpn_peer_center(s) : s;
            p[j + len] = qpn_peer_split((int16_t)(b - a), z);
        }
    }
}

static inline void qpn_peer_inverse_impl(int16_t p[256], unsigned dot)
{
    /* Scale each first-layer sum by 512 (1441 in Montgomery form)
     * and each difference by 512 times its root. Widen before adding.
     * Both legs are bounded by 3328. At layer three the sum is at
     * most 4*3328, within the centering domain. After centering,
     * all magnitudes are < 2500. Three more layers stay below
     * 20000, then the final layer stays below 5000. */
    for (unsigned i = 0; i < 64; ++i) {
        const int16_t z = qpn_peer_root[127 - i];
        for (unsigned j = 4*i; j < 4*i + 2; ++j) {
            const int32_t a = p[j], b = p[j + 2];
            if (dot) {
                p[j] = qpn_peer_split((int16_t)(a + b), 1441);
                p[j + 2] = qpn_peer_split((int16_t)(b - a), z);
            } else {
                p[j] = qpn_peer_mont(a + b, 1441);
                p[j + 2] = qpn_peer_mont(b - a, z);
            }
        }
    }
    qpn_peer_inverse_layer(p, 4, 0);
    qpn_peer_inverse_layer(p, 8, 1);
    qpn_peer_inverse_layer(p, 16, 0);
    qpn_peer_inverse_layer(p, 32, 0);
    qpn_peer_inverse_layer(p, 64, 1);
    qpn_peer_inverse_layer(p, 128, 0);
}

/* Each portable K=3 dot product accumulates six 12-bit by signed
 * 16-bit products, followed by one Montgomery reduction. Thus
 * |p[i]| <= floor((6 * 4095 + 3329) / 2) = 13949, including
 * cached operands. Both |a+b| and |b-a| are at most 27898.
 * Keep the existing scalar schedule for targets without SIMD. */
static inline void qpn_peer_inverse(int16_t p[256])
{
#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
    qpn_peer_stage_eight(p, 2, 1, 0);
    qpn_peer_stage_eight(p, 4, 1, 0);
    qpn_peer_stage_eight(p, 8, 1, 1);
    qpn_peer_stage_eight(p, 16, 1, 0);
    qpn_peer_stage_eight(p, 32, 1, 0);
    qpn_peer_stage_eight(p, 64, 1, 1);
    qpn_peer_stage_eight(p, 128, 1, 0);
#elif (defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))) || \
    (defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__))
    qpn_peer_inverse_impl(p, 1);
#else
    qpn_peer_inverse_impl(p, 0);
#endif
}

#endif
