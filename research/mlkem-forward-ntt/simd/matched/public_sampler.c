/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include "public_sampler.h"
#include <immintrin.h>

#ifdef QPN_TEST_COUNT_NTT
static unsigned long calls;
unsigned long qpn_sample_calls(void) { return calls; }
#endif

/* Public matrix rejection sampling for FIPS 203 SampleNTT. Each 48-byte
 * piece contains 16 triples. In each triple (a,b,c), extract a+256*(b&15)
 * and (b>>4)+16*c. Keep the accepted lanes in their original order. */
static inline __m512i decode(__m512i input)
{
    static const uint8_t indexes[64] = {
         0, 1, 1, 2,  3, 4, 4, 5,  6, 7, 7, 8,  9,10,10,11,
        12,13,13,14, 15,16,16,17, 18,19,19,20, 21,22,22,23,
        24,25,25,26, 27,28,28,29, 30,31,31,32, 33,34,34,35,
        36,37,37,38, 39,40,40,41, 42,43,43,44, 45,46,46,47
    };
    __m512i v = _mm512_permutexvar_epi8(_mm512_loadu_si512(indexes), input);
    v = _mm512_mask_srli_epi16(v, 0xaaaaaaaaU, v, 4);
    return _mm512_and_si512(v, _mm512_set1_epi16(4095));
}

/* Only complete triples from public XOF output enter this sampler. The
 * caller supplies a multiple of 12 bytes and space for 256 coefficients. */
unsigned qpn_sample_public(int16_t r[256], const uint8_t *buf, unsigned buflen)
{
#ifdef QPN_TEST_COUNT_NTT
    ++calls;
#endif
    const __m512i limit = _mm512_set1_epi16(3329);
    unsigned count = 0;
    /* The first eight pieces can emit at most 8 * 32 = 256 values.
     * No capacity test or masked tail handling is needed until then. */
    if (buflen >= 384) {
        for (unsigned i = 0; i < 8; i++) {
            __m512i x = decode(_mm512_maskz_loadu_epi32(0x0fff, buf + 48 * i));
            __mmask32 keep = _mm512_cmplt_epi16_mask(x, limit);
            _mm512_mask_compressstoreu_epi16(r + count, keep, x);
            count += (unsigned)__builtin_popcount(keep);
        }
        buf += 384;
        buflen -= 384;
    }
    while (buflen >= 48 && count <= 224) {
        __m512i x = decode(_mm512_maskz_loadu_epi32(0x0fff, buf));
        __mmask32 keep = _mm512_cmplt_epi16_mask(x, limit);
        _mm512_mask_compressstoreu_epi16(r + count, keep, x);
        count += (unsigned)__builtin_popcount(keep);
        buf += 48;
        buflen -= 48;
    }
    while (buflen && count < 256) {
        unsigned n = buflen < 48 ? buflen : 48;
        __mmask16 read = (__mmask16)_bzhi_u32(0xffffu, n / 4);
        __m512i x = decode(_mm512_maskz_loadu_epi32(read, buf));
        __mmask32 valid = _bzhi_u32(0xffffffffu, n / 3 * 2);
        __mmask32 keep = valid & _mm512_cmplt_epi16_mask(x, limit);
        unsigned have = (unsigned)__builtin_popcount(keep);
        unsigned take = have < 256 - count ? have : 256 - count;
        _mm512_mask_storeu_epi16(r + count, _bzhi_u32(0xffffffffu, take),
                                 _mm512_maskz_compress_epi16(keep, x));
        count += take;
        buf += n;
        buflen -= n;
    }
    return count;
}
