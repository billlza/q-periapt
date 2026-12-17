#include <emmintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define mlk_memcpy memcpy
#define REQUIRE(c) do { if (!(c)) return 1; } while (0)
/* A byte contains two consecutive eta=2 coefficients. Compute both
 * popcount differences in parallel, interleave in polynomial order,
 * then sign-extend the byte values [-2,2] into the output words.
 * Only fixed offsets and SSE2 operations are used. */
#define QPN_PEER_BYTE_CBD2 1
static inline void qpn_peer_cbd2(int16_t p[256], const uint8_t buf[128])
{
    const __m128i bits = _mm_set1_epi8(0x55);
    const __m128i mask = _mm_set1_epi8(3);
    for (unsigned j = 0; j < 128; j += 16) {
        __m128i x;
        mlk_memcpy(&x, buf + j, 16);
        const __m128i d = _mm_add_epi8(_mm_and_si128(x, bits),
            _mm_and_si128(_mm_srli_epi16(x, 1), bits));
        const __m128i even = _mm_sub_epi8(_mm_and_si128(d, mask),
            _mm_and_si128(_mm_srli_epi16(d, 2), mask));
        const __m128i odd = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(d, 4), mask),
            _mm_and_si128(_mm_srli_epi16(d, 6), mask));
        const __m128i lo = _mm_unpacklo_epi8(even, odd);
        const __m128i hi = _mm_unpackhi_epi8(even, odd);
        const __m128i p0 = _mm_srai_epi16(_mm_unpacklo_epi8(lo, lo), 8);
        const __m128i p1 = _mm_srai_epi16(_mm_unpackhi_epi8(lo, lo), 8);
        const __m128i p2 = _mm_srai_epi16(_mm_unpacklo_epi8(hi, hi), 8);
        const __m128i p3 = _mm_srai_epi16(_mm_unpackhi_epi8(hi, hi), 8);
        mlk_memcpy(p + 2*j, &p0, 16);
        mlk_memcpy(p + 2*j + 8, &p1, 16);
        mlk_memcpy(p + 2*j + 16, &p2, 16);
        mlk_memcpy(p + 2*j + 24, &p3, 16);
    }
}
static int check_cbd2_bytes(void)
{
    uint8_t stream[128];
    int16_t p[256];
    /* Cover every 16-bit word at every offset. The SSE2 shifts
     * operate on adjacent bytes, while the oracle reads single bits. */
    for (unsigned v = 0; v < 65536u; ++v) {
        for (unsigned j = 0; j < 128; j += 2) {
            const unsigned word = v + 73u*j;
            stream[j] = (uint8_t)word;
            stream[j+1] = (uint8_t)(word >> 8);
        }
        qpn_peer_cbd2(p, stream);
        for (unsigned i = 0; i < 256; ++i) {
            const unsigned x = (unsigned)stream[i/2] >> (4u * (i%2));
            const int pos = (int)(x & 1u) + (int)((x >> 1) & 1u);
            const int neg = (int)((x >> 2) & 1u) + (int)((x >> 3) & 1u);
            REQUIRE(p[i] == pos - neg);
        }
    }
    puts("PASS 65536 adjacent byte pairs at 64 CBD2 word offsets");
    return 0;
}
int main(void) {return check_cbd2_bytes();}
