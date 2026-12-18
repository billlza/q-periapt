/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Fold canonicalization into ciphertext compression. Each input is any
 * signed 16-bit coefficient. Unsigned wrap adds multiples of 2^d after
 * shifting, discarded by the final mask. Tested by research/mlkem-forward-ntt/prepared-public/portable/exhaustive.c.
 */
#ifndef QPN_PEER_PACK_H
#define QPN_PEER_PACK_H
#include <stdint.h>

#if defined(QPN_PEER_SSE2)
/* Split the scalar reciprocals at scale R = 65536:
 *   161271 / 2^25 = (315   - 1152/R) / R
 * 41285357 / 2^27 = (20159 - 8800/R) / R.
 * Let H and L be the signed high and unsigned low halves of m*x.
 * The signed correction C = floor(adj*x/R) is in [-4400,4400].
 * Rounding adds one to H exactly when L - 32768 >= -C.
 * Flip bit 15 of L for the signed comparison and use ~C = -C - 1
 * as the strict bound. The true comparison mask subtracts as -1. */
static inline __m128i qpn_peer_digits(const int16_t p[8], int16_t m,
                                      int16_t adj, int16_t mask)
{
    __m128i x;
    mlk_memcpy(&x, p, 16);
    const __m128i correction = _mm_mulhi_epi16(x, _mm_set1_epi16(adj));
    const __m128i lo = _mm_mullo_epi16(x, _mm_set1_epi16(m));
    const __m128i hi = _mm_mulhi_epi16(x, _mm_set1_epi16(m));
    const __m128i carry = _mm_cmpgt_epi16(_mm_xor_si128(lo, _mm_set1_epi16(-32768)),
                                          _mm_xor_si128(correction, _mm_set1_epi16(-1)));
    return _mm_and_si128(_mm_sub_epi16(hi, carry), _mm_set1_epi16(mask));
}

static inline __m128i qpn_peer_pairs_4(const int16_t p[8])
{
    const __m128i digits = qpn_peer_digits(p, 315, -1152, 15);
    return _mm_madd_epi16(digits, _mm_set1_epi32(0x00100001));
}
#endif

static inline uint32_t qpn_peer_digit_4(int16_t x)
{
    const uint32_t scaled = (uint32_t)(int32_t)x * 161271u;
    return (uint32_t)(((scaled + 16777216u) >> 25) & 15u);
}

static inline void qpn_peer_emit_4(uint8_t out[128], const int16_t p[256])
{
#if defined(QPN_PEER_SSE2)
    for (unsigned i = 0; i < 8; ++i) {
        const int16_t *v = p + 32*i;
        /* Each pair is in [0,255], so neither pack saturates. */
        const __m128i lo = _mm_packs_epi32(qpn_peer_pairs_4(v), qpn_peer_pairs_4(v + 8));
        const __m128i hi = _mm_packs_epi32(qpn_peer_pairs_4(v + 16), qpn_peer_pairs_4(v + 24));
        const __m128i bytes = _mm_packus_epi16(lo, hi);
        mlk_memcpy(out + 16*i, &bytes, 16);
    }
#else
    for (unsigned i = 0; i < 128; ++i) {
        const uint32_t a0 = qpn_peer_digit_4(p[2*i+0]);
        const uint32_t a1 = qpn_peer_digit_4(p[2*i+1]);
        out[i] = (uint8_t)(a0 | (a1 << 4));
    }
#endif
}

static inline uint32_t qpn_peer_digit_10(int16_t x)
{
    const uint64_t scaled = (uint64_t)(int64_t)x * 41285357u;
    return (uint32_t)(((scaled + 67108864u) >> 27) & 1023u);
}

static inline void qpn_peer_emit_10(uint8_t out[320], const int16_t p[256])
{
#if defined(QPN_PEER_SSE2)
    const __m128i low32 = _mm_set_epi32(0, -1, 0, -1);
    const __m128i low64 = _mm_set_epi32(0, 0, -1, -1);
    for (unsigned i = 0; i < 32; ++i) {
        const __m128i digits = qpn_peer_digits(p + 8*i, 20159, -8800, 1023);
        /* Form four 20-bit pairs, then two 40-bit groups. Remove
         * the 24-bit gap and write exactly ten bytes per iteration. */
        const __m128i pairs = _mm_madd_epi16(digits, _mm_set1_epi32(0x04000001));
        const __m128i groups = _mm_or_si128(_mm_and_si128(low32, pairs),
            _mm_srli_epi64(_mm_andnot_si128(low32, pairs), 12));
        const __m128i bytes = _mm_or_si128(_mm_and_si128(low64, groups),
            _mm_srli_si128(_mm_andnot_si128(low64, groups), 3));
        const uint16_t tail = (uint16_t)_mm_extract_epi16(bytes, 4);
        mlk_memcpy(out + 10*i, &bytes, 8);
        mlk_memcpy(out + 10*i + 8, &tail, 2);
    }
#else
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t a0 = qpn_peer_digit_10(p[4*i+0]);
        const uint32_t a1 = qpn_peer_digit_10(p[4*i+1]);
        const uint32_t a2 = qpn_peer_digit_10(p[4*i+2]);
        const uint32_t a3 = qpn_peer_digit_10(p[4*i+3]);
        out[5*i+0] = (uint8_t)(a0);
        out[5*i+1] = (uint8_t)((a0 >> 8) | (a1 << 2));
        out[5*i+2] = (uint8_t)((a1 >> 6) | (a2 << 4));
        out[5*i+3] = (uint8_t)((a2 >> 4) | (a3 << 6));
        out[5*i+4] = (uint8_t)((a3 >> 2));
    }
#endif
}

#endif
