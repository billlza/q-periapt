
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <emmintrin.h>
#define QPN_BATCH_PUBLIC_MATRIX 1
#define QPN_PEER_SSE2 1
#define mlk_memcpy memcpy
#define mlk_zeroize(x,n) memset(x,0,n)
static const uint64_t ref_rc[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};

/* Rho and pi map (x,y) to (y, 2*x+3*y mod 5). AArch64 uses a
 * single state. On x86-64, four independent states share a round
 * schedule, with no architecture-specific instructions required. */
#if defined(QPN_BATCH_PUBLIC_MATRIX)
#define QPN_WORD(i) a[i][lane]
static inline __attribute__((always_inline)) void ref_permute(uint64_t a[25][4])
#else
#define QPN_WORD(i) a[i]
static void qpn_scalar_permute(uint64_t a[25])
#endif
{
#if defined(QPN_SCALAR_KECCAK) && defined(__clang__)
#pragma clang loop unroll_count(2)
#endif
    for (unsigned rnd = 0; rnd < 24; ++rnd) {
#if defined(QPN_BATCH_PUBLIC_MATRIX)
        for (unsigned lane = 0; lane < 4; ++lane)
#endif
        {
            const uint64_t c0 = QPN_WORD(0) ^ QPN_WORD(5) ^ QPN_WORD(10) ^ QPN_WORD(15) ^ QPN_WORD(20);
            const uint64_t c1 = QPN_WORD(1) ^ QPN_WORD(6) ^ QPN_WORD(11) ^ QPN_WORD(16) ^ QPN_WORD(21);
            const uint64_t c2 = QPN_WORD(2) ^ QPN_WORD(7) ^ QPN_WORD(12) ^ QPN_WORD(17) ^ QPN_WORD(22);
            const uint64_t c3 = QPN_WORD(3) ^ QPN_WORD(8) ^ QPN_WORD(13) ^ QPN_WORD(18) ^ QPN_WORD(23);
            const uint64_t c4 = QPN_WORD(4) ^ QPN_WORD(9) ^ QPN_WORD(14) ^ QPN_WORD(19) ^ QPN_WORD(24);
            const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
            const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
            const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
            const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
            const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
            const uint64_t b0 = (QPN_WORD(0) ^ d0);
            const uint64_t b10 = (((QPN_WORD(1) ^ d1) << 1) | ((QPN_WORD(1) ^ d1) >> 63));
            const uint64_t b20 = (((QPN_WORD(2) ^ d2) << 62) | ((QPN_WORD(2) ^ d2) >> 2));
            const uint64_t b5 = (((QPN_WORD(3) ^ d3) << 28) | ((QPN_WORD(3) ^ d3) >> 36));
            const uint64_t b15 = (((QPN_WORD(4) ^ d4) << 27) | ((QPN_WORD(4) ^ d4) >> 37));
            const uint64_t b16 = (((QPN_WORD(5) ^ d0) << 36) | ((QPN_WORD(5) ^ d0) >> 28));
            const uint64_t b1 = (((QPN_WORD(6) ^ d1) << 44) | ((QPN_WORD(6) ^ d1) >> 20));
            const uint64_t b11 = (((QPN_WORD(7) ^ d2) << 6) | ((QPN_WORD(7) ^ d2) >> 58));
            const uint64_t b21 = (((QPN_WORD(8) ^ d3) << 55) | ((QPN_WORD(8) ^ d3) >> 9));
            const uint64_t b6 = (((QPN_WORD(9) ^ d4) << 20) | ((QPN_WORD(9) ^ d4) >> 44));
            const uint64_t b7 = (((QPN_WORD(10) ^ d0) << 3) | ((QPN_WORD(10) ^ d0) >> 61));
            const uint64_t b17 = (((QPN_WORD(11) ^ d1) << 10) | ((QPN_WORD(11) ^ d1) >> 54));
            const uint64_t b2 = (((QPN_WORD(12) ^ d2) << 43) | ((QPN_WORD(12) ^ d2) >> 21));
            const uint64_t b12 = (((QPN_WORD(13) ^ d3) << 25) | ((QPN_WORD(13) ^ d3) >> 39));
            const uint64_t b22 = (((QPN_WORD(14) ^ d4) << 39) | ((QPN_WORD(14) ^ d4) >> 25));
            const uint64_t b23 = (((QPN_WORD(15) ^ d0) << 41) | ((QPN_WORD(15) ^ d0) >> 23));
            const uint64_t b8 = (((QPN_WORD(16) ^ d1) << 45) | ((QPN_WORD(16) ^ d1) >> 19));
            const uint64_t b18 = (((QPN_WORD(17) ^ d2) << 15) | ((QPN_WORD(17) ^ d2) >> 49));
            const uint64_t b3 = (((QPN_WORD(18) ^ d3) << 21) | ((QPN_WORD(18) ^ d3) >> 43));
            const uint64_t b13 = (((QPN_WORD(19) ^ d4) << 8) | ((QPN_WORD(19) ^ d4) >> 56));
            const uint64_t b14 = (((QPN_WORD(20) ^ d0) << 18) | ((QPN_WORD(20) ^ d0) >> 46));
            const uint64_t b24 = (((QPN_WORD(21) ^ d1) << 2) | ((QPN_WORD(21) ^ d1) >> 62));
            const uint64_t b9 = (((QPN_WORD(22) ^ d2) << 61) | ((QPN_WORD(22) ^ d2) >> 3));
            const uint64_t b19 = (((QPN_WORD(23) ^ d3) << 56) | ((QPN_WORD(23) ^ d3) >> 8));
            const uint64_t b4 = (((QPN_WORD(24) ^ d4) << 14) | ((QPN_WORD(24) ^ d4) >> 50));
            QPN_WORD(0) = b0 ^ ((~b1) & b2) ^ ref_rc[rnd];
            QPN_WORD(1) = b1 ^ ((~b2) & b3);
            QPN_WORD(2) = b2 ^ ((~b3) & b4);
            QPN_WORD(3) = b3 ^ ((~b4) & b0);
            QPN_WORD(4) = b4 ^ ((~b0) & b1);
            QPN_WORD(5) = b5 ^ ((~b6) & b7);
            QPN_WORD(6) = b6 ^ ((~b7) & b8);
            QPN_WORD(7) = b7 ^ ((~b8) & b9);
            QPN_WORD(8) = b8 ^ ((~b9) & b5);
            QPN_WORD(9) = b9 ^ ((~b5) & b6);
            QPN_WORD(10) = b10 ^ ((~b11) & b12);
            QPN_WORD(11) = b11 ^ ((~b12) & b13);
            QPN_WORD(12) = b12 ^ ((~b13) & b14);
            QPN_WORD(13) = b13 ^ ((~b14) & b10);
            QPN_WORD(14) = b14 ^ ((~b10) & b11);
            QPN_WORD(15) = b15 ^ ((~b16) & b17);
            QPN_WORD(16) = b16 ^ ((~b17) & b18);
            QPN_WORD(17) = b17 ^ ((~b18) & b19);
            QPN_WORD(18) = b18 ^ ((~b19) & b15);
            QPN_WORD(19) = b19 ^ ((~b15) & b16);
            QPN_WORD(20) = b20 ^ ((~b21) & b22);
            QPN_WORD(21) = b21 ^ ((~b22) & b23);
            QPN_WORD(22) = b22 ^ ((~b23) & b24);
            QPN_WORD(23) = b23 ^ ((~b24) & b20);
            QPN_WORD(24) = b24 ^ ((~b20) & b21);
        }
    }
}

#undef QPN_WORD
static const uint64_t qpn_piota[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};

/* Rho and pi map (x,y) to (y, 2*x+3*y mod 5). AArch64 uses a
 * single state. On x86-64, four independent states share a round
 * schedule, with no architecture-specific instructions required. */
#if defined(QPN_BATCH_PUBLIC_MATRIX)
#define QPN_WORD(i) pair[i]
typedef uint64_t qpn_lane_pair __attribute__((vector_size(16)));
static inline __attribute__((always_inline)) void qpn_parallel_permute(uint64_t a[25][4])
#else
#define QPN_WORD(i) a[i]
static void qpn_scalar_permute(uint64_t a[25])
#endif
{
#if defined(QPN_BATCH_PUBLIC_MATRIX)
    /* Keep just two independent states live across all 24 rounds. */
    for (unsigned lane = 0; lane < 4; lane += 2) {
        qpn_lane_pair pair[25];
        for (unsigned j = 0; j < 25; ++j) mlk_memcpy(&pair[j], &a[j][lane], 16);
#else
    {
        typedef uint64_t qpn_lane_pair;
#if defined(__clang__)
#pragma clang loop unroll_count(2)
#endif
#endif
        for (unsigned rnd = 0; rnd < 24; ++rnd) {
            const qpn_lane_pair c0 = QPN_WORD(0) ^ QPN_WORD(5) ^ QPN_WORD(10) ^ QPN_WORD(15) ^ QPN_WORD(20);
            const qpn_lane_pair c1 = QPN_WORD(1) ^ QPN_WORD(6) ^ QPN_WORD(11) ^ QPN_WORD(16) ^ QPN_WORD(21);
            const qpn_lane_pair c2 = QPN_WORD(2) ^ QPN_WORD(7) ^ QPN_WORD(12) ^ QPN_WORD(17) ^ QPN_WORD(22);
            const qpn_lane_pair c3 = QPN_WORD(3) ^ QPN_WORD(8) ^ QPN_WORD(13) ^ QPN_WORD(18) ^ QPN_WORD(23);
            const qpn_lane_pair c4 = QPN_WORD(4) ^ QPN_WORD(9) ^ QPN_WORD(14) ^ QPN_WORD(19) ^ QPN_WORD(24);
            const qpn_lane_pair d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
            const qpn_lane_pair d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
            const qpn_lane_pair d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
            const qpn_lane_pair d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
            const qpn_lane_pair d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
            const qpn_lane_pair b0 = (QPN_WORD(0) ^ d0);
            const qpn_lane_pair b10 = (((QPN_WORD(1) ^ d1) << 1) | ((QPN_WORD(1) ^ d1) >> 63));
            const qpn_lane_pair b20 = (((QPN_WORD(2) ^ d2) << 62) | ((QPN_WORD(2) ^ d2) >> 2));
            const qpn_lane_pair b5 = (((QPN_WORD(3) ^ d3) << 28) | ((QPN_WORD(3) ^ d3) >> 36));
            const qpn_lane_pair b15 = (((QPN_WORD(4) ^ d4) << 27) | ((QPN_WORD(4) ^ d4) >> 37));
            const qpn_lane_pair b16 = (((QPN_WORD(5) ^ d0) << 36) | ((QPN_WORD(5) ^ d0) >> 28));
            const qpn_lane_pair b1 = (((QPN_WORD(6) ^ d1) << 44) | ((QPN_WORD(6) ^ d1) >> 20));
            const qpn_lane_pair b11 = (((QPN_WORD(7) ^ d2) << 6) | ((QPN_WORD(7) ^ d2) >> 58));
            const qpn_lane_pair b21 = (((QPN_WORD(8) ^ d3) << 55) | ((QPN_WORD(8) ^ d3) >> 9));
            const qpn_lane_pair b6 = (((QPN_WORD(9) ^ d4) << 20) | ((QPN_WORD(9) ^ d4) >> 44));
            const qpn_lane_pair b7 = (((QPN_WORD(10) ^ d0) << 3) | ((QPN_WORD(10) ^ d0) >> 61));
            const qpn_lane_pair b17 = (((QPN_WORD(11) ^ d1) << 10) | ((QPN_WORD(11) ^ d1) >> 54));
            const qpn_lane_pair b2 = (((QPN_WORD(12) ^ d2) << 43) | ((QPN_WORD(12) ^ d2) >> 21));
            const qpn_lane_pair b12 = (((QPN_WORD(13) ^ d3) << 25) | ((QPN_WORD(13) ^ d3) >> 39));
            const qpn_lane_pair b22 = (((QPN_WORD(14) ^ d4) << 39) | ((QPN_WORD(14) ^ d4) >> 25));
            const qpn_lane_pair b23 = (((QPN_WORD(15) ^ d0) << 41) | ((QPN_WORD(15) ^ d0) >> 23));
            const qpn_lane_pair b8 = (((QPN_WORD(16) ^ d1) << 45) | ((QPN_WORD(16) ^ d1) >> 19));
            const qpn_lane_pair b18 = (((QPN_WORD(17) ^ d2) << 15) | ((QPN_WORD(17) ^ d2) >> 49));
            const qpn_lane_pair b3 = (((QPN_WORD(18) ^ d3) << 21) | ((QPN_WORD(18) ^ d3) >> 43));
            const qpn_lane_pair b13 = (((QPN_WORD(19) ^ d4) << 8) | ((QPN_WORD(19) ^ d4) >> 56));
            const qpn_lane_pair b14 = (((QPN_WORD(20) ^ d0) << 18) | ((QPN_WORD(20) ^ d0) >> 46));
            const qpn_lane_pair b24 = (((QPN_WORD(21) ^ d1) << 2) | ((QPN_WORD(21) ^ d1) >> 62));
            const qpn_lane_pair b9 = (((QPN_WORD(22) ^ d2) << 61) | ((QPN_WORD(22) ^ d2) >> 3));
            const qpn_lane_pair b19 = (((QPN_WORD(23) ^ d3) << 56) | ((QPN_WORD(23) ^ d3) >> 8));
            const qpn_lane_pair b4 = (((QPN_WORD(24) ^ d4) << 14) | ((QPN_WORD(24) ^ d4) >> 50));
            QPN_WORD(0) = b0 ^ ((~b1) & b2) ^ qpn_piota[rnd];
            QPN_WORD(1) = b1 ^ ((~b2) & b3);
            QPN_WORD(2) = b2 ^ ((~b3) & b4);
            QPN_WORD(3) = b3 ^ ((~b4) & b0);
            QPN_WORD(4) = b4 ^ ((~b0) & b1);
            QPN_WORD(5) = b5 ^ ((~b6) & b7);
            QPN_WORD(6) = b6 ^ ((~b7) & b8);
            QPN_WORD(7) = b7 ^ ((~b8) & b9);
            QPN_WORD(8) = b8 ^ ((~b9) & b5);
            QPN_WORD(9) = b9 ^ ((~b5) & b6);
            QPN_WORD(10) = b10 ^ ((~b11) & b12);
            QPN_WORD(11) = b11 ^ ((~b12) & b13);
            QPN_WORD(12) = b12 ^ ((~b13) & b14);
            QPN_WORD(13) = b13 ^ ((~b14) & b10);
            QPN_WORD(14) = b14 ^ ((~b10) & b11);
            QPN_WORD(15) = b15 ^ ((~b16) & b17);
            QPN_WORD(16) = b16 ^ ((~b17) & b18);
            QPN_WORD(17) = b17 ^ ((~b18) & b19);
            QPN_WORD(18) = b18 ^ ((~b19) & b15);
            QPN_WORD(19) = b19 ^ ((~b15) & b16);
            QPN_WORD(20) = b20 ^ ((~b21) & b22);
            QPN_WORD(21) = b21 ^ ((~b22) & b23);
            QPN_WORD(22) = b22 ^ ((~b23) & b24);
            QPN_WORD(23) = b23 ^ ((~b24) & b20);
            QPN_WORD(24) = b24 ^ ((~b20) & b21);
        }
#if defined(QPN_BATCH_PUBLIC_MATRIX)
        for (unsigned j = 0; j < 25; ++j) mlk_memcpy(&a[j][lane], &pair[j], 16);
        mlk_zeroize(pair, sizeof(pair));
#endif
    }
}

#undef QPN_WORD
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

int main(void) {
  uint8_t in[128]; int16_t out[256];
  for(unsigned j=0;j<65536;j++) {
    for(unsigned i=0;i<128;i++) in[i]=(uint8_t)((j>>(8*(i%2)))+i/2);
    qpn_peer_cbd2(out,in);
    for(unsigned i=0;i<256;i++) {
      unsigned v=(unsigned)in[i/2]>>(4*(i%2));
      int t=(int)(v&1u)+(int)((v>>1)&1u)-(int)((v>>2)&1u)-(int)((v>>3)&1u);
      if(t!=out[i]) return 1;
    }
  }
  uint64_t x[25][4], y[25][4], r=7;
  for(unsigned t=0;t<8192;t++) {
    for(unsigned i=0;i<25;i++) for(unsigned j=0;j<4;j++) {
      r ^= r<<13; r ^= r>>7; r ^= r<<17; x[i][j]=r;
    }
    memcpy(y,x,sizeof(y));ref_permute(x); qpn_parallel_permute(y);
    if(memcmp(x,y,sizeof(y))) return 2;
  }
  puts("PASS 65536 CBD2 inputs and 8192 Keccak batches");
  return 0;
}
