/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_RESEARCH_NTT_PROFILE_H
#define QPN_RESEARCH_NTT_PROFILE_H
#if !defined(__x86_64__) || !defined(__SSE2__)
#error This research kernel requires x86-64 SSE2
#endif

#define MLK_USE_NATIVE_NTT
#include "native/api.h"
#include <emmintrin.h>
#include "twiddles.h"

#ifdef QPN_TEST_MONTGOMERY_NTT
#include "montgomery_twiddles.h"
#define QPN_NTT_ROOTS qpn_ntt_montgomery_roots
#define QPN_NTT_AUX qpn_ntt_montgomery_factors
#else
#define QPN_NTT_ROOTS qpn_ntt_roots
#define QPN_NTT_AUX qpn_ntt_scales
#endif

/* z is centered; scaled is the nearest integer to 65536*z/3329.
 * With signed high product h=floor(x*scaled/65536), r=x*z-h*3329
 * lies strictly between -833 and 4162 for any signed 16-bit x.
 * Its low 16 bits therefore recover r in signed representation. */
static inline __m128i qpn_ntt_twiddle(__m128i x, __m128i z, __m128i scaled)
{
    const __m128i q = _mm_set1_epi16(3329);
#ifdef QPN_TEST_MONTGOMERY_NTT
    /* z = centered(root * 65536 mod q), scaled = signed16(z/q mod 65536).
     * m = signed16(x*scaled) makes x*z-m*q divisible by 65536. Its equal
     * low words cancel, so the two signed high products give the quotient.
     * |quotient| <= 2496 for every signed 16-bit input. Seven butterflies
     * therefore stay within 3328 + 7*2496 = 20800 < 8*q < 32768. */
    const __m128i m = _mm_mullo_epi16(x, scaled);
    return _mm_sub_epi16(_mm_mulhi_epi16(x, z), _mm_mulhi_epi16(m, q));
#else
    __m128i h = _mm_mulhi_epi16(x, scaled);
    __m128i r = _mm_sub_epi16(_mm_mullo_epi16(x, z), _mm_mullo_epi16(h, q));
    __m128i above_half = _mm_cmpgt_epi16(r, _mm_set1_epi16(1664));
    return _mm_sub_epi16(r, _mm_and_si128(above_half, q));
#endif
}

static inline __m128i qpn_ntt_pair(const int16_t *v)
{
    return _mm_setr_epi16(v[0], v[0], v[0], v[0], v[1], v[1], v[1], v[1]);
}

static inline __m128i qpn_ntt_quad(const int16_t *v)
{
    return _mm_setr_epi16(v[0], v[0], v[1], v[1], v[2], v[2], v[3], v[3]);
}

/* Layer width >= 8 has one public twiddle per contiguous group. */
static inline void qpn_ntt_wide(int16_t p[256], unsigned width)
{
    unsigned k = 128u / width;
    for (unsigned start = 0; start < 256; start += width * 2u, ++k) {
        __m128i z = _mm_set1_epi16(QPN_NTT_ROOTS[k]);
        __m128i scale = _mm_set1_epi16(QPN_NTT_AUX[k]);
        for (unsigned j = start; j < start + width; j += 8) {
            int16_t *lo = p + j;
            int16_t *hi = lo + width;
            __m128i x = _mm_loadu_si128((const __m128i_u *)lo);
            __m128i y = _mm_loadu_si128((const __m128i_u *)hi);
            __m128i t = qpn_ntt_twiddle(y, z, scale);
            _mm_storeu_si128((__m128i_u *)lo, _mm_add_epi16(x, t));
            _mm_storeu_si128((__m128i_u *)hi, _mm_sub_epi16(x, t));
        }
    }
}

#ifdef QPN_TEST_COUNT_NTT
static unsigned long qpn_test_ntt_calls;
#endif

MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_ntt_native(int16_t p[MLKEM_N])
{
#ifdef QPN_TEST_COUNT_NTT
    ++qpn_test_ntt_calls;
#endif
#ifdef QPN_TEST_THREE_LAYER_NTT
    const unsigned last_wide = 16;
#else
    const unsigned last_wide = 8;
#endif
    for (unsigned width = 128; width >= last_wide; width >>= 1) {
        qpn_ntt_wide(p, width);
    }
    /* Fuse the last two layers in registers on each 16-coefficient tile.
     * Each 32-bit lane in the final layer holds one even/odd coefficient pair. */
    for (unsigned j = 0; j < 256; j += 16) {
        unsigned k4 = 32u + j / 8u;
        unsigned k2 = 64u + j / 4u;
        __m128i a = _mm_loadu_si128((const __m128i_u *)(p + j));
        __m128i b = _mm_loadu_si128((const __m128i_u *)(p + j + 8u));
#ifdef QPN_TEST_THREE_LAYER_NTT
        /* The width-eight butterfly uses exactly these two loaded vectors.
         * Its public twiddle advances once per 16-coefficient tile. */
        const unsigned k8 = 16u + j / 16u;
        const __m128i product = qpn_ntt_twiddle(b, _mm_set1_epi16(QPN_NTT_ROOTS[k8]),
                                                _mm_set1_epi16(QPN_NTT_AUX[k8]));
        b = _mm_sub_epi16(a, product);
        a = _mm_add_epi16(a, product);
#endif
        __m128i lhs = _mm_unpacklo_epi64(a, b);
        __m128i rhs = _mm_unpackhi_epi64(a, b);
        __m128i t = qpn_ntt_twiddle(rhs, qpn_ntt_pair(QPN_NTT_ROOTS + k4),
                                   qpn_ntt_pair(QPN_NTT_AUX + k4));
        __m128i sum = _mm_add_epi16(lhs, t);
        __m128i diff = _mm_sub_epi16(lhs, t);
        a = _mm_unpacklo_epi64(sum, diff);
        b = _mm_unpackhi_epi64(sum, diff);
        a = _mm_shuffle_epi32(a, _MM_SHUFFLE(3, 1, 2, 0));
        b = _mm_shuffle_epi32(b, _MM_SHUFFLE(3, 1, 2, 0));
        lhs = _mm_unpacklo_epi64(a, b);
        rhs = _mm_unpackhi_epi64(a, b);
        t = qpn_ntt_twiddle(rhs, qpn_ntt_quad(QPN_NTT_ROOTS + k2),
                            qpn_ntt_quad(QPN_NTT_AUX + k2));
        sum = _mm_add_epi16(lhs, t);
        diff = _mm_sub_epi16(lhs, t);
        _mm_storeu_si128((__m128i_u *)(p + j), _mm_unpacklo_epi32(sum, diff));
        _mm_storeu_si128((__m128i_u *)(p + j + 8u), _mm_unpackhi_epi32(sum, diff));
    }
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
