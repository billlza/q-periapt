/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_RESEARCH_KECCAK_SSE2_H
#define QPN_RESEARCH_KECCAK_SSE2_H
#if !defined(__x86_64__) || !defined(__SSE2__)
#error This research permutation requires x86-64 SSE2
#endif
/* Two independent FIPS 202 states occupy the two 64-bit SSE2 lanes.
 * The caller retains mlkem-native's four consecutive 25-lane states.
 * Only public round indices and fixed offsets affect control or memory. */
#include <emmintrin.h>
#include <stdint.h>
#define MLK_USE_NATIVE_FIPS202_X4
#include "fips202/native/api.h"
#define QPN_KROL(v, n) _mm_or_si128(_mm_slli_epi64((v), (n)), _mm_srli_epi64((v), 64-(n)))
static const uint64_t qpn_keccak_round_constants[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082), UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088), UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b), UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080), UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008),
};

static __attribute__((noinline)) void qpn_keccak_sse2_pair(uint64_t *lo, uint64_t *hi)
{
    __m128i a0 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 0)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 0)));
    __m128i a1 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 1)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 1)));
    __m128i a2 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 2)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 2)));
    __m128i a3 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 3)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 3)));
    __m128i a4 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 4)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 4)));
    __m128i a5 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 5)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 5)));
    __m128i a6 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 6)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 6)));
    __m128i a7 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 7)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 7)));
    __m128i a8 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 8)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 8)));
    __m128i a9 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 9)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 9)));
    __m128i a10 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 10)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 10)));
    __m128i a11 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 11)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 11)));
    __m128i a12 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 12)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 12)));
    __m128i a13 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 13)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 13)));
    __m128i a14 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 14)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 14)));
    __m128i a15 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 15)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 15)));
    __m128i a16 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 16)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 16)));
    __m128i a17 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 17)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 17)));
    __m128i a18 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 18)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 18)));
    __m128i a19 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 19)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 19)));
    __m128i a20 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 20)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 20)));
    __m128i a21 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 21)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 21)));
    __m128i a22 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 22)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 22)));
    __m128i a23 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 23)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 23)));
    __m128i a24 = _mm_unpacklo_epi64(_mm_loadl_epi64((const __m128i_u *)(lo + 24)),
                                            _mm_loadl_epi64((const __m128i_u *)(hi + 24)));
    for (unsigned round = 0; round < 24; ++round) {
        const __m128i c0 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_xor_si128(a0, a5), a10), a15), a20);
        const __m128i c1 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_xor_si128(a1, a6), a11), a16), a21);
        const __m128i c2 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_xor_si128(a2, a7), a12), a17), a22);
        const __m128i c3 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_xor_si128(a3, a8), a13), a18), a23);
        const __m128i c4 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_xor_si128(a4, a9), a14), a19), a24);
        const __m128i d0 = _mm_xor_si128(c4, QPN_KROL(c1, 1));
        const __m128i d1 = _mm_xor_si128(c0, QPN_KROL(c2, 1));
        const __m128i d2 = _mm_xor_si128(c1, QPN_KROL(c3, 1));
        const __m128i d3 = _mm_xor_si128(c2, QPN_KROL(c4, 1));
        const __m128i d4 = _mm_xor_si128(c3, QPN_KROL(c0, 1));
        a0 = _mm_xor_si128(a0, d0);
        a1 = _mm_xor_si128(a1, d1);
        a2 = _mm_xor_si128(a2, d2);
        a3 = _mm_xor_si128(a3, d3);
        a4 = _mm_xor_si128(a4, d4);
        a5 = _mm_xor_si128(a5, d0);
        a6 = _mm_xor_si128(a6, d1);
        a7 = _mm_xor_si128(a7, d2);
        a8 = _mm_xor_si128(a8, d3);
        a9 = _mm_xor_si128(a9, d4);
        a10 = _mm_xor_si128(a10, d0);
        a11 = _mm_xor_si128(a11, d1);
        a12 = _mm_xor_si128(a12, d2);
        a13 = _mm_xor_si128(a13, d3);
        a14 = _mm_xor_si128(a14, d4);
        a15 = _mm_xor_si128(a15, d0);
        a16 = _mm_xor_si128(a16, d1);
        a17 = _mm_xor_si128(a17, d2);
        a18 = _mm_xor_si128(a18, d3);
        a19 = _mm_xor_si128(a19, d4);
        a20 = _mm_xor_si128(a20, d0);
        a21 = _mm_xor_si128(a21, d1);
        a22 = _mm_xor_si128(a22, d2);
        a23 = _mm_xor_si128(a23, d3);
        a24 = _mm_xor_si128(a24, d4);
        const __m128i b0 = a0;
        const __m128i b10 = QPN_KROL(a1, 1);
        const __m128i b20 = QPN_KROL(a2, 62);
        const __m128i b5 = QPN_KROL(a3, 28);
        const __m128i b15 = QPN_KROL(a4, 27);
        const __m128i b16 = QPN_KROL(a5, 36);
        const __m128i b1 = QPN_KROL(a6, 44);
        const __m128i b11 = QPN_KROL(a7, 6);
        const __m128i b21 = QPN_KROL(a8, 55);
        const __m128i b6 = QPN_KROL(a9, 20);
        const __m128i b7 = QPN_KROL(a10, 3);
        const __m128i b17 = QPN_KROL(a11, 10);
        const __m128i b2 = QPN_KROL(a12, 43);
        const __m128i b12 = QPN_KROL(a13, 25);
        const __m128i b22 = QPN_KROL(a14, 39);
        const __m128i b23 = QPN_KROL(a15, 41);
        const __m128i b8 = QPN_KROL(a16, 45);
        const __m128i b18 = QPN_KROL(a17, 15);
        const __m128i b3 = QPN_KROL(a18, 21);
        const __m128i b13 = QPN_KROL(a19, 8);
        const __m128i b14 = QPN_KROL(a20, 18);
        const __m128i b24 = QPN_KROL(a21, 2);
        const __m128i b9 = QPN_KROL(a22, 61);
        const __m128i b19 = QPN_KROL(a23, 56);
        const __m128i b4 = QPN_KROL(a24, 14);
        a0 = _mm_xor_si128(b0, _mm_andnot_si128(b1, b2));
        a1 = _mm_xor_si128(b1, _mm_andnot_si128(b2, b3));
        a2 = _mm_xor_si128(b2, _mm_andnot_si128(b3, b4));
        a3 = _mm_xor_si128(b3, _mm_andnot_si128(b4, b0));
        a4 = _mm_xor_si128(b4, _mm_andnot_si128(b0, b1));
        a5 = _mm_xor_si128(b5, _mm_andnot_si128(b6, b7));
        a6 = _mm_xor_si128(b6, _mm_andnot_si128(b7, b8));
        a7 = _mm_xor_si128(b7, _mm_andnot_si128(b8, b9));
        a8 = _mm_xor_si128(b8, _mm_andnot_si128(b9, b5));
        a9 = _mm_xor_si128(b9, _mm_andnot_si128(b5, b6));
        a10 = _mm_xor_si128(b10, _mm_andnot_si128(b11, b12));
        a11 = _mm_xor_si128(b11, _mm_andnot_si128(b12, b13));
        a12 = _mm_xor_si128(b12, _mm_andnot_si128(b13, b14));
        a13 = _mm_xor_si128(b13, _mm_andnot_si128(b14, b10));
        a14 = _mm_xor_si128(b14, _mm_andnot_si128(b10, b11));
        a15 = _mm_xor_si128(b15, _mm_andnot_si128(b16, b17));
        a16 = _mm_xor_si128(b16, _mm_andnot_si128(b17, b18));
        a17 = _mm_xor_si128(b17, _mm_andnot_si128(b18, b19));
        a18 = _mm_xor_si128(b18, _mm_andnot_si128(b19, b15));
        a19 = _mm_xor_si128(b19, _mm_andnot_si128(b15, b16));
        a20 = _mm_xor_si128(b20, _mm_andnot_si128(b21, b22));
        a21 = _mm_xor_si128(b21, _mm_andnot_si128(b22, b23));
        a22 = _mm_xor_si128(b22, _mm_andnot_si128(b23, b24));
        a23 = _mm_xor_si128(b23, _mm_andnot_si128(b24, b20));
        a24 = _mm_xor_si128(b24, _mm_andnot_si128(b20, b21));
        a0 = _mm_xor_si128(a0, _mm_set1_epi64x((long long)qpn_keccak_round_constants[round]));
    }
    _mm_storel_epi64((__m128i_u *)(lo + 0), a0);
    _mm_storel_epi64((__m128i_u *)(hi + 0), _mm_srli_si128(a0, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 1), a1);
    _mm_storel_epi64((__m128i_u *)(hi + 1), _mm_srli_si128(a1, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 2), a2);
    _mm_storel_epi64((__m128i_u *)(hi + 2), _mm_srli_si128(a2, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 3), a3);
    _mm_storel_epi64((__m128i_u *)(hi + 3), _mm_srli_si128(a3, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 4), a4);
    _mm_storel_epi64((__m128i_u *)(hi + 4), _mm_srli_si128(a4, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 5), a5);
    _mm_storel_epi64((__m128i_u *)(hi + 5), _mm_srli_si128(a5, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 6), a6);
    _mm_storel_epi64((__m128i_u *)(hi + 6), _mm_srli_si128(a6, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 7), a7);
    _mm_storel_epi64((__m128i_u *)(hi + 7), _mm_srli_si128(a7, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 8), a8);
    _mm_storel_epi64((__m128i_u *)(hi + 8), _mm_srli_si128(a8, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 9), a9);
    _mm_storel_epi64((__m128i_u *)(hi + 9), _mm_srli_si128(a9, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 10), a10);
    _mm_storel_epi64((__m128i_u *)(hi + 10), _mm_srli_si128(a10, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 11), a11);
    _mm_storel_epi64((__m128i_u *)(hi + 11), _mm_srli_si128(a11, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 12), a12);
    _mm_storel_epi64((__m128i_u *)(hi + 12), _mm_srli_si128(a12, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 13), a13);
    _mm_storel_epi64((__m128i_u *)(hi + 13), _mm_srli_si128(a13, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 14), a14);
    _mm_storel_epi64((__m128i_u *)(hi + 14), _mm_srli_si128(a14, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 15), a15);
    _mm_storel_epi64((__m128i_u *)(hi + 15), _mm_srli_si128(a15, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 16), a16);
    _mm_storel_epi64((__m128i_u *)(hi + 16), _mm_srli_si128(a16, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 17), a17);
    _mm_storel_epi64((__m128i_u *)(hi + 17), _mm_srli_si128(a17, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 18), a18);
    _mm_storel_epi64((__m128i_u *)(hi + 18), _mm_srli_si128(a18, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 19), a19);
    _mm_storel_epi64((__m128i_u *)(hi + 19), _mm_srli_si128(a19, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 20), a20);
    _mm_storel_epi64((__m128i_u *)(hi + 20), _mm_srli_si128(a20, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 21), a21);
    _mm_storel_epi64((__m128i_u *)(hi + 21), _mm_srli_si128(a21, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 22), a22);
    _mm_storel_epi64((__m128i_u *)(hi + 22), _mm_srli_si128(a22, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 23), a23);
    _mm_storel_epi64((__m128i_u *)(hi + 23), _mm_srli_si128(a23, 8));
    _mm_storel_epi64((__m128i_u *)(lo + 24), a24);
    _mm_storel_epi64((__m128i_u *)(hi + 24), _mm_srli_si128(a24, 8));
}

#ifdef QPN_TEST_COUNT_NTT
static unsigned long qpn_test_keccak_calls;
#endif
MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x4_native(uint64_t *state)
{
#ifdef QPN_TEST_COUNT_NTT
    ++qpn_test_keccak_calls;
#endif
    qpn_keccak_sse2_pair(state, state + 25);
    qpn_keccak_sse2_pair(state + 50, state + 75);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#undef QPN_KROL
#endif
