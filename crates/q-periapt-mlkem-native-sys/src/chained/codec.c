/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include "codec.h"
#include <immintrin.h>

/* FIPS 203 ByteEncode_12. Each dword holds a + 4096*b. Pack four
 * triples inside each 128-bit lane, then concatenate the four groups.
 * Each masked memory operation covers exactly 48 bytes, including at the end. */
void qpn_030_encode12(uint8_t out[384], const int16_t p[256])
{
    const __m512i pack = _mm512_broadcast_i32x4(
        _mm_setr_epi8(0,1,2, 4,5,6, 8,9,10, 12,13,14, -1,-1,-1,-1));
    const __m512i index = _mm512_setr_epi32(0,1,2, 4,5,6, 8,9,10, 12,13,14, 0,0,0,0);
    for (unsigned i = 0; i < 8; ++i) {
        __m512i v = _mm512_loadu_si512(p + 32*i);
        v = _mm512_madd_epi16(v, _mm512_set1_epi32(0x10000001));
        v = _mm512_permutexvar_epi32(index, _mm512_shuffle_epi8(v, pack));
        _mm512_mask_storeu_epi32(out + 48*i, 0x0fff, v);
    }
}

/* Preserve all 12 bits. The caller performs canonical-key validation. */
void qpn_030_decode12(int16_t p[256], const uint8_t in[384])
{
    const __m512i index = _mm512_setr_epi32(0,1,2,0, 3,4,5,0, 6,7,8,0, 9,10,11,0);
    const __m512i unpack = _mm512_broadcast_i32x4(
        _mm_setr_epi8(0,1,1,2, 3,4,4,5, 6,7,7,8, 9,10,10,11));
    for (unsigned i = 0; i < 8; ++i) {
        __m512i v = _mm512_maskz_loadu_epi32(0x0fff, in + 48*i);
        v = _mm512_shuffle_epi8(_mm512_permutexvar_epi32(index, v), unpack);
        v = _mm512_mask_srli_epi16(v, 0xaaaaaaaaU, v, 4);
        _mm512_storeu_si512(p + 32*i, _mm512_and_si512(v, _mm512_set1_epi16(4095)));
    }
}
