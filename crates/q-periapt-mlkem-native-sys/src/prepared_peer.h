/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private ML-KEM-768 extension for the mlkem-native 2.1.0 SCU.
 * Retain only public values. Use fixed-size copies into aligned objects
 * for arithmetic. Rust keeps the opaque bytes private and tier-bound.
 */
#include "src/fips202/keccakf1600.h"
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
#include "peer_inverse.h"
#include "peer_pack.h"

#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error This implementation only supports ML-KEM-768
#endif
#ifdef MLK_USE_NATIVE_NTT_CUSTOM_ORDER
#error This implementation requires the portable coefficient order
#endif

/* For a 12-bit candidate the 32-bit difference has its top bit
 * set exactly when x < 3329. Both forms consume only public data. */
static inline unsigned qpn_public_accept(unsigned x)
{
#if defined(QPN_PEER_SSE2) && !defined(__clang__)
    return (uint32_t)(x - 3329u) >> 31;
#else
    return (unsigned)(x < 3329u);
#endif
}

/* Public SHAKE128 matrix expansion for one-shot and prepared ML-KEM-768.
 * Eight consecutive candidates can write at most eight coefficients.
 * A rejected value is overwritten at the next store. Only the accepted
 * prefix is consumed. No secret or secret-dependent index enters here. */
static unsigned qpn_collect_public(int16_t r[256], unsigned n, const uint8_t *s, unsigned bytes)
{
    while (bytes >= 12u && n <= 248u) {
        /* Two overlapping, unaligned-safe loads span exactly 12 bytes.
         * The first load supplies bits 0..47, the second bits 48..95. */
#if defined(MLK_SYS_LITTLE_ENDIAN)
        uint64_t lo, hi;
        mlk_memcpy(&lo, s, 8);
        mlk_memcpy(&hi, s + 4, 8);
        const unsigned x0 = (unsigned)lo & 4095u;
        const unsigned x1 = (unsigned)(lo >> 12) & 4095u;
        const unsigned x2 = (unsigned)(lo >> 24) & 4095u;
        const unsigned x3 = (unsigned)(lo >> 36) & 4095u;
        const unsigned x4 = (unsigned)(hi >> 16) & 4095u;
        const unsigned x5 = (unsigned)(hi >> 28) & 4095u;
        const unsigned x6 = (unsigned)(hi >> 40) & 4095u;
        const unsigned x7 = (unsigned)(hi >> 52) & 4095u;
#else
        const unsigned x0 = (unsigned)((uint32_t)s[0] | ((uint32_t)s[1] << 8)) & 4095u;
        const unsigned x1 = ((unsigned)((uint32_t)s[1] | ((uint32_t)s[2] << 8)) >> 4);
        const unsigned x2 = (unsigned)((uint32_t)s[3] | ((uint32_t)s[4] << 8)) & 4095u;
        const unsigned x3 = ((unsigned)((uint32_t)s[4] | ((uint32_t)s[5] << 8)) >> 4);
        const unsigned x4 = (unsigned)((uint32_t)s[6] | ((uint32_t)s[7] << 8)) & 4095u;
        const unsigned x5 = ((unsigned)((uint32_t)s[7] | ((uint32_t)s[8] << 8)) >> 4);
        const unsigned x6 = (unsigned)((uint32_t)s[9] | ((uint32_t)s[10] << 8)) & 4095u;
        const unsigned x7 = ((unsigned)((uint32_t)s[10] | ((uint32_t)s[11] << 8)) >> 4);
#endif
        r[n] = (int16_t)x0;
        n += qpn_public_accept(x0);
        r[n] = (int16_t)x1;
        n += qpn_public_accept(x1);
        r[n] = (int16_t)x2;
        n += qpn_public_accept(x2);
        r[n] = (int16_t)x3;
        n += qpn_public_accept(x3);
        r[n] = (int16_t)x4;
        n += qpn_public_accept(x4);
        r[n] = (int16_t)x5;
        n += qpn_public_accept(x5);
        r[n] = (int16_t)x6;
        n += qpn_public_accept(x6);
        r[n] = (int16_t)x7;
        n += qpn_public_accept(x7);
        s += 12;
        bytes -= 12;
    }
    while (bytes >= 3 && n < 256) {
        unsigned a = (unsigned)s[0] | (((unsigned)s[1] & 15u) << 8);
        unsigned b = ((unsigned)s[1] >> 4) | ((unsigned)s[2] << 4);
        r[n] = (int16_t)a;
        n += qpn_public_accept(a);
        if (n == 256) break;
        r[n] = (int16_t)b;
        n += qpn_public_accept(b);
        bytes -= 3;
        s += 3;
    }
    return n;
}

#if defined(MLK_SYS_LITTLE_ENDIAN)
#if defined(__linux__) && defined(__x86_64__) && defined(__SSE2__) && \
    defined(__GNUC__) && defined(__OPTIMIZE__) && !defined(__OPTIMIZE_SIZE__)
#define QPN_BATCH_PUBLIC_MATRIX 1
#elif defined(__linux__) && defined(__aarch64__) && defined(__GNUC__) && \
    defined(__OPTIMIZE__) && !defined(__OPTIMIZE_SIZE__)
#define QPN_SCALAR_KECCAK 1
#endif

#if defined(QPN_BATCH_PUBLIC_MATRIX) || defined(QPN_SCALAR_KECCAK)
/* Keccak-f[1600] round constants, in the order used by mlkem-native. */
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
#define QPN_WORD(i) a[i][lane]
static inline __attribute__((always_inline)) void qpn_parallel_permute(uint64_t a[25][4])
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
    }
}

#undef QPN_WORD
#endif

#if defined(QPN_BATCH_PUBLIC_MATRIX)
#if defined(QPN_MLKEM_PEER_BMI)
/* Consume the low 48 bits as four public candidates. The caller
 * reserves space for all four stores, even if every value is accepted. */
static inline unsigned qpn_collect_four(int16_t r[256], unsigned n, uint64_t w)
{
    const unsigned x0 = (unsigned)w & 4095u;
    r[n] = (int16_t)x0;
    n += qpn_public_accept(x0);
    const unsigned x1 = (unsigned)(w >> 12) & 4095u;
    r[n] = (int16_t)x1;
    n += qpn_public_accept(x1);
    const unsigned x2 = (unsigned)(w >> 24) & 4095u;
    r[n] = (int16_t)x2;
    n += qpn_public_accept(x2);
    const unsigned x3 = (unsigned)(w >> 36) & 4095u;
    r[n] = (int16_t)x3;
    n += qpn_public_accept(x3);
    return n;
}

/* Each SHAKE128 rate block has seven groups of three 64-bit words.
 * Read one public lane in place. The four 48-bit windows span bits
 * 0..47, 48..95, 96..143 and 144..191 of a group in stream order.
 * At most 16 coefficients are written per group. Near the end, use
 * the bounded byte collector for each remaining group until full. */
__attribute__((noinline))
static unsigned qpn_collect_words(int16_t r[256], unsigned n,
                                  uint64_t a[25][4], unsigned u)
{
    unsigned j = 0;
    for (; j < 21 && n <= 240; j += 3) {
        const uint64_t x = a[j][u], y = a[j + 1][u], z = a[j + 2][u];
        n = qpn_collect_four(r, n, x);
        n = qpn_collect_four(r, n, (x >> 48) | (y << 16));
        n = qpn_collect_four(r, n, (y >> 32) | (z << 32));
        n = qpn_collect_four(r, n, z >> 16);
    }
    for (; j < 21 && n < 256; j += 3) {
        const uint64_t tail[3] = {a[j][u], a[j + 1][u], a[j + 2][u]};
        n = qpn_collect_public(r, n, (const uint8_t *)tail, sizeof(tail));
    }
    return n;
}

#include <immintrin.h>

/* AVX-512VL Keccak-f[1600] for the three public SHAKE128 streams
 * and H(ek). Each vector has four 64-bit lanes in the existing layout.
 * XOR3 uses truth table 0x96. Chi is x ^ (~y & z), truth table 0xd2.
 * Keep this separate from the secret sampler and the baseline code. */
__attribute__((target("avx2,avx512f,avx512vl"), noinline))
static void qpn_public_permute_vl(uint64_t a[25][4])
{
    __m256i v[25];
    mlk_memcpy(v, a, sizeof(v));
    for (unsigned rnd = 0; rnd < 24; ++rnd) {
#define QPN_XOR3(x,y,z) _mm256_ternarylogic_epi64((x), (y), (z), 0x96)
#define QPN_PARITY(i) QPN_XOR3(QPN_XOR3(v[i], v[i+5], v[i+10]), v[i+15], v[i+20])
        const __m256i c0 = QPN_PARITY(0), c1 = QPN_PARITY(1), c2 = QPN_PARITY(2);
        const __m256i c3 = QPN_PARITY(3), c4 = QPN_PARITY(4);
#undef QPN_PARITY
#define QPN_THETA(i,l,r) do { \
            const __m256i d = _mm256_rol_epi64(r, 1); \
            v[i] = QPN_XOR3(v[i], l, d); \
            v[i+5] = QPN_XOR3(v[i+5], l, d); \
            v[i+10] = QPN_XOR3(v[i+10], l, d); \
            v[i+15] = QPN_XOR3(v[i+15], l, d); \
            v[i+20] = QPN_XOR3(v[i+20], l, d); \
        } while (0)
        QPN_THETA(0, c4, c1);
        QPN_THETA(1, c0, c2);
        QPN_THETA(2, c1, c3);
        QPN_THETA(3, c2, c4);
        QPN_THETA(4, c3, c0);
#undef QPN_THETA
#undef QPN_XOR3
        /* Rho and pi in destination row order. */
#define QPN_ROL(i,n) _mm256_rol_epi64(v[i], n)
        const __m256i b[25] = {
            v[0], QPN_ROL(6,44), QPN_ROL(12,43), QPN_ROL(18,21), QPN_ROL(24,14),
            QPN_ROL(3,28), QPN_ROL(9,20), QPN_ROL(10,3), QPN_ROL(16,45), QPN_ROL(22,61),
            QPN_ROL(1,1), QPN_ROL(7,6), QPN_ROL(13,25), QPN_ROL(19,8), QPN_ROL(20,18),
            QPN_ROL(4,27), QPN_ROL(5,36), QPN_ROL(11,10), QPN_ROL(17,15), QPN_ROL(23,56),
            QPN_ROL(2,62), QPN_ROL(8,55), QPN_ROL(14,39), QPN_ROL(15,41), QPN_ROL(21,2)
        };
#undef QPN_ROL
#define QPN_CHI(i,x,y,z) v[i+x] = _mm256_ternarylogic_epi64(b[i+x], b[i+y], b[i+z], 0xd2)
#define QPN_ROW(i) do { \
            QPN_CHI(i,0,1,2); QPN_CHI(i,1,2,3); QPN_CHI(i,2,3,4); \
            QPN_CHI(i,3,4,0); QPN_CHI(i,4,0,1); \
        } while (0)
        QPN_ROW(0);
        QPN_ROW(5);
        QPN_ROW(10);
        QPN_ROW(15);
        QPN_ROW(20);
#undef QPN_ROW
#undef QPN_CHI
        v[0] = _mm256_xor_si256(v[0], _mm256_set1_epi64x((long long)qpn_piota[rnd]));
    }
    mlk_memcpy(a, v, sizeof(v));
}

/* Each public 8-bit acceptance mask indexes byte pairs in stream order.
 * Expand from high bit to low bit, prepending accepted pairs. If bit 0
 * is clear, append a zero to allow the empty mask in C99. At most seven
 * pairs precede that zero. The caller only uses the accepted prefix. */
#define QPN_IDX1(...) {__VA_ARGS__ 0}, {0,1,__VA_ARGS__}
#define QPN_IDX2(...) QPN_IDX1(__VA_ARGS__), QPN_IDX1(2,3,__VA_ARGS__)
#define QPN_IDX3(...) QPN_IDX2(__VA_ARGS__), QPN_IDX2(4,5,__VA_ARGS__)
#define QPN_IDX4(...) QPN_IDX3(__VA_ARGS__), QPN_IDX3(6,7,__VA_ARGS__)
#define QPN_IDX5(...) QPN_IDX4(__VA_ARGS__), QPN_IDX4(8,9,__VA_ARGS__)
#define QPN_IDX6(...) QPN_IDX5(__VA_ARGS__), QPN_IDX5(10,11,__VA_ARGS__)
#define QPN_IDX7(...) QPN_IDX6(__VA_ARGS__), QPN_IDX6(12,13,__VA_ARGS__)
static const uint8_t qpn_pack_index[256][16] = {QPN_IDX7(), QPN_IDX7(14,15,)};
#undef QPN_IDX7
#undef QPN_IDX6
#undef QPN_IDX5
#undef QPN_IDX4
#undef QPN_IDX3
#undef QPN_IDX2
#undef QPN_IDX1

/* Avoid assuming a separate CPU feature for population counts. */
#define QPN_COUNT2(n) n, n+1, n+1, n+2
#define QPN_COUNT4(n) QPN_COUNT2(n), QPN_COUNT2(n+1), QPN_COUNT2(n+1), QPN_COUNT2(n+2)
#define QPN_COUNT6(n) QPN_COUNT4(n), QPN_COUNT4(n+1), QPN_COUNT4(n+1), QPN_COUNT4(n+2)
static const uint8_t qpn_pack_size[256] = {
    QPN_COUNT6(0), QPN_COUNT6(1), QPN_COUNT6(1), QPN_COUNT6(2)
};
#undef QPN_COUNT6
#undef QPN_COUNT4
#undef QPN_COUNT2

/* For each 24-byte group, the two overlapping 16-byte halves cover
 * bytes 0..11 and 12..23 respectively. The shuffled adjacent byte
 * pairs contain alternating low and high 12-bit values. Compact each
 * half in order using the public acceptance mask. Both stores fit
 * when n <= 240. Near the end, copy only the bounded prefix.
 * Table addresses and output offsets depend on public rho only. */
__attribute__((target("avx2")))
static inline unsigned qpn_collect_wide(int16_t r[256], unsigned n,
                                        uint64_t a[25][4], unsigned u)
{
    const __m256i sel = _mm256_setr_epi8(
        0,1,1,2,3,4,4,5,6,7,7,8,9,10,10,11,
        4,5,5,6,7,8,8,9,10,11,11,12,13,14,14,15);
    for (unsigned j = 0; j < 21 && n < 256; j += 3) {
        const __m256i src = _mm256_setr_epi64x((long long)a[j][u],
            (long long)a[j + 1][u], (long long)a[j + 1][u], (long long)a[j + 2][u]);
        const __m256i pairs = _mm256_shuffle_epi8(src, sel);
        const __m256i lanes = _mm256_blend_epi16(pairs, _mm256_srli_epi16(pairs, 4), 0xaa);
        const __m256i values = _mm256_and_si256(lanes, _mm256_set1_epi16(4095));
        const __m256i keep = _mm256_cmpgt_epi16(_mm256_set1_epi16(3329), values);
        const __m128i bits = _mm_packs_epi16(_mm256_castsi256_si128(keep),
                                             _mm256_extracti128_si256(keep, 1));
        const unsigned mask = (unsigned)_mm_movemask_epi8(bits);
        const unsigned lo = mask & 255u, hi = mask >> 8;
        __m128i l, h;
        mlk_memcpy(&l, qpn_pack_index[lo], 16);
        mlk_memcpy(&h, qpn_pack_index[hi], 16);
        l = _mm_shuffle_epi8(_mm256_castsi256_si128(values), l);
        h = _mm_shuffle_epi8(_mm256_extracti128_si256(values, 1), h);
        const unsigned left = qpn_pack_size[lo], count = left + qpn_pack_size[hi];
        if (n <= 240) {
            mlk_memcpy(r + n, &l, 16);
            mlk_memcpy(r + n + left, &h, 16);
            n += count;
        } else {
            int16_t tail[16];
            const unsigned take = count < 256 - n ? count : 256 - n;
            mlk_memcpy(tail, &l, 16);
            mlk_memcpy(tail + left, &h, 16);
            mlk_memcpy(r + n, tail, sizeof(*tail) * take);
            n += take;
        }
    }
    return n;
}
#endif

/* Each row needs three SHAKE128 permutations per polynomial before
 * rejection tails. The fourth stream computes H(ek) in input order:
 * SHA3-256 on 1184 bytes takes eight full rate blocks and one last
 * 96-byte fragment. Carry that state between rows, never between keys. */
/* build.rs sets this marker only for portable-one-shot on Linux x86-64
 * GNU without native dispatch. It does not imply CPU support for BMI. */
#if defined(QPN_MLKEM_PEER_BMI)
/* Mode 0 is baseline, 1 uses AVX2 and 2 adds AVX-512VL for Keccak. */
static inline __attribute__((always_inline)) void qpn_fill_public_mode(
    mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184], unsigned wide)
#else
static void qpn_matrix_and_hash(mlk_polymat *out, uint8_t digest[32],
                                const uint8_t pk[1184])
#endif
{
    MLK_ALIGN uint64_t state[25];
    MLK_ALIGN uint64_t a[25][4] = {{0}};
    for (unsigned row = 0; row < 3; ++row) {
        unsigned used[3] = {0};
        mlk_memcpy(state, pk + 1152, 32);
        for (unsigned u = 0; u < 3; ++u) {
            for (unsigned j = 0; j < 4; ++j) a[j][u] = state[j];
            a[4][u] = 0x1f0000u | row | (u << 8);
            for (unsigned j = 5; j < 25; ++j) a[j][u] = 0;
            a[20][u] = UINT64_C(1) << 63;
        }
        for (unsigned k = 0; k < 3; ++k) {
            const unsigned block = 3u * row + k;
            const unsigned words = block == 8u ? 12u : 17u;
            for (unsigned j = 0; j < words; ++j) {
                uint64_t word;
                mlk_memcpy(&word, pk + 136u * block + 8u * j, 8);
                a[j][3] ^= word;
            }
            if (block == 8u) {
                a[12][3] ^= 0x06u;
                a[16][3] ^= UINT64_C(1) << 63;
            }
#if defined(QPN_MLKEM_PEER_BMI)
            if (wide == 2) qpn_public_permute_vl(a);
            else
#endif
                qpn_parallel_permute(a);
            for (unsigned u = 0; u < 3; ++u) {
#if defined(QPN_MLKEM_PEER_BMI)
                int16_t *r = out->vec[row].vec[u].coeffs;
                used[u] = wide ? qpn_collect_wide(r, used[u], a, u)
                               : qpn_collect_words(r, used[u], a, u);
#else
                for (unsigned j = 0; j < 21; ++j) state[j] = a[j][u];
                used[u] = qpn_collect_public(out->vec[row].vec[u].coeffs, used[u],
                                             (const uint8_t *)state, MLK_XOF_RATE);
#endif
            }
        }
        /* Extra public squeezes never advance the digest stream. */
        for (unsigned u = 0; u < 3; ++u) {
            if (used[u] == 256) continue;
            for (unsigned j = 0; j < 25; ++j) state[j] = a[j][u];
            do {
                mlk_keccakf1600_permute(state);
                used[u] = qpn_collect_public(out->vec[row].vec[u].coeffs, used[u],
                                             (const uint8_t *)state, MLK_XOF_RATE);
            } while (used[u] < 256);
        }
    }
    for (unsigned j = 0; j < 4; ++j) mlk_memcpy(digest + 8u * j, &a[j][3], 8);
    mlk_zeroize(a, sizeof(a));
    mlk_zeroize(state, sizeof(state));
}

#if defined(QPN_MLKEM_PEER_BMI)
/* A separate function confines wide instructions to public input
 * expansion. Caller and fallback keep the baseline instruction set. */
__attribute__((target("avx2"), noinline))
static void qpn_public_wide(mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184])
{
    qpn_fill_public_mode(out, digest, pk, 1);
}

/* Only the permutation needs AVX-512. Keep the collector and the
 * outer loop on AVX2, as in qpn_public_wide. */
__attribute__((target("avx2"), noinline))
static void qpn_public_vl(mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184])
{
    qpn_fill_public_mode(out, digest, pk, 2);
}

static inline int qpn_public_has_vl(void)
{
    return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("avx512f") &&
           __builtin_cpu_supports("avx512vl") && __builtin_cpu_supports("avx512dq") &&
           __builtin_cpu_supports("ssse3") && __builtin_cpu_supports("sse4.1");
}

static inline __attribute__((always_inline)) void qpn_fill_public(
    mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184])
{
    qpn_fill_public_mode(out, digest, pk, 0);
}

static void qpn_matrix_and_hash(mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184])
{
    if (qpn_public_has_vl()) {
        qpn_public_vl(out, digest, pk);
        return;
    }
    if (__builtin_cpu_supports("avx2")) {
        qpn_public_wide(out, digest, pk);
        return;
    }
    qpn_fill_public(out, digest, pk);
}
#endif
#else

/* SHAKE128 on exactly rho || row || column. The SHAKE suffix 0x1f
 * follows byte 33 and the last rate bit is bit 63 of lane 20.
 * Rejection counts and additional squeezes depend only on public rho. */
static void qpn_public_matrix(mlk_polymat *out, const uint8_t rho[32])
{
    MLK_ALIGN uint64_t state[25];
    for (unsigned i = 0; i < 9; ++i) {
        int16_t *r = out->vec[i/3].vec[i%3].coeffs;
        mlk_memcpy(state, rho, 32);
        for (unsigned j = 5; j < 25; ++j) state[j] = 0;
        state[4] = 0x1f0000u | (i/3) | ((i%3) << 8);
        state[20] = UINT64_C(1) << 63;
        unsigned n = 0;
        do {
#if defined(QPN_SCALAR_KECCAK)
            qpn_scalar_permute(state);
#else
            mlk_keccakf1600_permute(state);
#endif
            n = qpn_collect_public(r, n, (const uint8_t *)state, MLK_XOF_RATE);
        } while (n < 256);
    }
    mlk_zeroize(state, sizeof(state));
}
#endif

#else
static void qpn_public_matrix(mlk_polymat *out, const uint8_t rho[32])
{
    MLK_ALIGN uint8_t seed[34];
    MLK_ALIGN uint8_t stream[3 * MLK_XOF_RATE];
    mlk_memcpy(seed, rho, 32);
    for (unsigned i = 0; i < 9; ++i) {
        mlk_xof_ctx state;
        int16_t *r = out->vec[i/3].vec[i%3].coeffs;
        seed[32] = (uint8_t)(i/3);
        seed[33] = (uint8_t)(i%3);
        mlk_xof_init(&state);
        mlk_xof_absorb(&state, seed, 34);
        mlk_xof_squeezeblocks(stream, 3, &state);
        unsigned n = qpn_collect_public(r, 0, stream, 3 * MLK_XOF_RATE);
        while (n < 256) {
            mlk_xof_squeezeblocks(stream, 1, &state);
            n = qpn_collect_public(r, n, stream, MLK_XOF_RATE);
        }
        mlk_xof_release(&state);
    }
    mlk_zeroize(seed, sizeof(seed));
    mlk_zeroize(stream, sizeof(stream));
}

#endif

#if defined(QPN_PEER_NEON) && !defined(QPN_MLKEM_FREESTANDING) && !defined(__ANDROID__) && \
    ((defined(__clang__) && __clang_major__ >= 14) || (!defined(__clang__) && __GNUC__ >= 10))
#include <sys/auxv.h>
#if defined(AT_HWCAP) && defined(HWCAP_SHA3)
#define QPN_PUBLIC_ARM_SHA3 1
/* Public inputs only. Keep the translation unit at the baseline ISA.
 * Two states in word-major order share theta, rho/pi and chi. XAR
 * rotates right, so use the complement of the Keccak rotation. */
#if defined(__clang__)
__attribute__((target("sha3"), noinline))
#else
__attribute__((target("+sha3"), noinline))
#endif
static void qpn_public_sha3_pair(uint64x2_t a[25])
{
    for (unsigned rnd = 0; rnd < 24; ++rnd) {
        const uint64x2_t c0 = veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]);
        const uint64x2_t c1 = veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]);
        const uint64x2_t c2 = veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]);
        const uint64x2_t c3 = veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]);
        const uint64x2_t c4 = veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]);
        const uint64x2_t d0 = vrax1q_u64(c4, c1);
        const uint64x2_t d1 = vrax1q_u64(c0, c2);
        const uint64x2_t d2 = vrax1q_u64(c1, c3);
        const uint64x2_t d3 = vrax1q_u64(c2, c4);
        const uint64x2_t d4 = vrax1q_u64(c3, c0);
        const uint64x2_t b0 = veorq_u64(a[0], d0);
        const uint64x2_t b10 = vxarq_u64(a[1], d1, 63);
        const uint64x2_t b20 = vxarq_u64(a[2], d2, 2);
        const uint64x2_t b5 = vxarq_u64(a[3], d3, 36);
        const uint64x2_t b15 = vxarq_u64(a[4], d4, 37);
        const uint64x2_t b16 = vxarq_u64(a[5], d0, 28);
        const uint64x2_t b1 = vxarq_u64(a[6], d1, 20);
        const uint64x2_t b11 = vxarq_u64(a[7], d2, 58);
        const uint64x2_t b21 = vxarq_u64(a[8], d3, 9);
        const uint64x2_t b6 = vxarq_u64(a[9], d4, 44);
        const uint64x2_t b7 = vxarq_u64(a[10], d0, 61);
        const uint64x2_t b17 = vxarq_u64(a[11], d1, 54);
        const uint64x2_t b2 = vxarq_u64(a[12], d2, 21);
        const uint64x2_t b12 = vxarq_u64(a[13], d3, 39);
        const uint64x2_t b22 = vxarq_u64(a[14], d4, 25);
        const uint64x2_t b23 = vxarq_u64(a[15], d0, 23);
        const uint64x2_t b8 = vxarq_u64(a[16], d1, 19);
        const uint64x2_t b18 = vxarq_u64(a[17], d2, 49);
        const uint64x2_t b3 = vxarq_u64(a[18], d3, 43);
        const uint64x2_t b13 = vxarq_u64(a[19], d4, 56);
        const uint64x2_t b14 = vxarq_u64(a[20], d0, 46);
        const uint64x2_t b24 = vxarq_u64(a[21], d1, 62);
        const uint64x2_t b9 = vxarq_u64(a[22], d2, 3);
        const uint64x2_t b19 = vxarq_u64(a[23], d3, 8);
        const uint64x2_t b4 = vxarq_u64(a[24], d4, 50);
        a[0] = vbcaxq_u64(b0, b2, b1);
        a[1] = vbcaxq_u64(b1, b3, b2);
        a[2] = vbcaxq_u64(b2, b4, b3);
        a[3] = vbcaxq_u64(b3, b0, b4);
        a[4] = vbcaxq_u64(b4, b1, b0);
        a[5] = vbcaxq_u64(b5, b7, b6);
        a[6] = vbcaxq_u64(b6, b8, b7);
        a[7] = vbcaxq_u64(b7, b9, b8);
        a[8] = vbcaxq_u64(b8, b5, b9);
        a[9] = vbcaxq_u64(b9, b6, b5);
        a[10] = vbcaxq_u64(b10, b12, b11);
        a[11] = vbcaxq_u64(b11, b13, b12);
        a[12] = vbcaxq_u64(b12, b14, b13);
        a[13] = vbcaxq_u64(b13, b10, b14);
        a[14] = vbcaxq_u64(b14, b11, b10);
        a[15] = vbcaxq_u64(b15, b17, b16);
        a[16] = vbcaxq_u64(b16, b18, b17);
        a[17] = vbcaxq_u64(b17, b19, b18);
        a[18] = vbcaxq_u64(b18, b15, b19);
        a[19] = vbcaxq_u64(b19, b16, b15);
        a[20] = vbcaxq_u64(b20, b22, b21);
        a[21] = vbcaxq_u64(b21, b23, b22);
        a[22] = vbcaxq_u64(b22, b24, b23);
        a[23] = vbcaxq_u64(b23, b20, b24);
        a[24] = vbcaxq_u64(b24, b21, b20);
        a[0] = veorq_u64(a[0], vdupq_n_u64(qpn_piota[rnd]));
    }
}

/* Pair the first two columns of each row. Pair its third column
 * with three consecutive SHA3-256 blocks, retaining the digest across
 * rows. Additional SHAKE128 blocks use just the short stream. */
static void qpn_fill_public_arm(mlk_polymat *out, uint8_t digest[32], const uint8_t pk[1184])
{
    MLK_ALIGN uint64x2_t a[25];
    MLK_ALIGN uint64_t hash[25] = {0}, stream[2][25];
    for (unsigned row = 0; row < 3; ++row) {
        for (unsigned col = 0; col < 3; col += 2) {
            const unsigned width = col == 0 ? 2u : 1u;
            for (unsigned i = 0; i < 25; ++i) a[i] = vdupq_n_u64(0);
            for (unsigned i = 0; i < 4; ++i) {
                uint64_t word;
                mlk_memcpy(&word, pk + 1152 + 8 * i, 8);
                a[i] = vdupq_n_u64(word);
            }
            const uint64_t suffix = 0x1f0000u | row | (col << 8);
            a[4] = vcombine_u64(vcreate_u64(suffix), vcreate_u64(suffix + 256));
            a[20] = vdupq_n_u64(UINT64_C(1) << 63);
            if (col == 2)
                for (unsigned i = 0; i < 25; ++i) a[i] = vsetq_lane_u64(hash[i], a[i], 1);
            unsigned n[2] = {0};
            for (unsigned k = 0; k < 3; ++k) {
                if (col == 2) {
                    const unsigned block = row * 3 + k;
                    const unsigned count = block == 8 ? 12u : 17u;
                    for (unsigned i = 0; i < count; ++i) {
                        uint64_t word;
                        mlk_memcpy(&word, pk + 136 * block + 8 * i, 8);
                        a[i] = veorq_u64(a[i], vcombine_u64(vcreate_u64(0), vcreate_u64(word)));
                    }
                    if (block == 8) {
                        a[12] = veorq_u64(a[12], vcombine_u64(vcreate_u64(0), vcreate_u64(6)));
                        a[16] = veorq_u64(a[16], vcombine_u64(vcreate_u64(0), vcreate_u64(UINT64_C(1) << 63)));
                    }
                }
                qpn_public_sha3_pair(a);
                for (unsigned i = 0; i < 21; ++i) {
                    stream[0][i] = vgetq_lane_u64(a[i], 0);
                    stream[1][i] = vgetq_lane_u64(a[i], 1);
                }
                for (unsigned j = 0; j < width; ++j)
                    n[j] = qpn_collect_public(out->vec[row].vec[col+j].coeffs, n[j],
                                               (const uint8_t *)stream[j], MLK_XOF_RATE);
            }
            if (col == 2)
                for (unsigned i = 0; i < 25; ++i) hash[i] = vgetq_lane_u64(a[i], 1);
            for (unsigned j = 0; j < width; ++j) {
                if (n[j] == 256) continue;
                for (unsigned i = 21; i < 25; ++i)
                    stream[j][i] = j == 0 ? vgetq_lane_u64(a[i], 0) : vgetq_lane_u64(a[i], 1);
                do {
                    qpn_scalar_permute(stream[j]);
                    n[j] = qpn_collect_public(out->vec[row].vec[col+j].coeffs, n[j],
                                               (const uint8_t *)stream[j], MLK_XOF_RATE);
                } while (n[j] < 256);
            }
        }
    }
    mlk_memcpy(digest, hash, 32);
    mlk_zeroize(hash, sizeof(hash));
    mlk_zeroize(stream, sizeof(stream));
    mlk_zeroize(a, sizeof(a));
}
#endif
#endif

static int qpn_public_expand(mlk_polymat *matrix, mlk_polyvec *public_vector,
                             uint8_t digest[32], const uint8_t pk[1184])
{
#if defined(QPN_PEER_NEON)
    uint16x8_t high = vdupq_n_u16(0);

    /* Each 24-byte read gives eight triples. Deinterleave their two 12-bit
     * coefficients and restore the original even/odd order on store. The
     * last read ends at byte 1151, immediately before the public seed. */
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 256; j += 16) {
            const uint8x8x3_t b = vld3_u8(pk + 384 * i + 3 * (j / 2));
            const uint16x8_t middle = vmovl_u8(b.val[1]);
            const uint16x8_t even = vandq_u16(
                vorrq_u16(vmovl_u8(b.val[0]), vshlq_n_u16(middle, 8)), vdupq_n_u16(4095));
            const uint16x8_t odd = vorrq_u16(vshrq_n_u16(middle, 4), vshll_n_u8(b.val[2], 4));
            int16x8x2_t pair;
            pair.val[0] = vreinterpretq_s16_u16(even);
            pair.val[1] = vreinterpretq_s16_u16(odd);
            vst2q_s16(public_vector->vec[i].coeffs + j, pair);
            high = vmaxq_u16(high, vmaxq_u16(even, odd));
        }
    }
    if (vmaxvq_u16(high) >= 3329) return MLK_ERR_INVALID_PK;
#elif defined(QPN_BATCH_PUBLIC_MATRIX) && !defined(__clang__)
    /* Unpack four 12-bit public coefficients into four 16-bit lanes.
     * Separate the two 24-bit pairs, then the two values per pair.
     * Adding 4096 - 3329 = 767 in each lane cannot carry out of its
     * 16 bits. Bit 12 detects x >= 3329. Fold before branching. */
    uint64_t bad = 0;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 64; ++j) {
            uint64_t x;
            /* The final load includes two bytes of rho. The masks
             * discard both before any coefficient is checked or stored. */
            mlk_memcpy(&x, pk + 384*i + 6*j, 8);
            const uint64_t pairs = (x & UINT64_C(0xffffff)) |
                ((x << 8) & UINT64_C(0x00ffffff00000000));
            const uint64_t lanes = (pairs & UINT64_C(0x00000fff00000fff)) |
                ((pairs << 4) & UINT64_C(0x0fff00000fff0000));
            mlk_memcpy(public_vector->vec[i].coeffs + 4*j, &lanes, 8);
            bad |= lanes + UINT64_C(0x02ff02ff02ff02ff);
        }
    }
    if ((bad & UINT64_C(0x1000100010001000)) != 0) return MLK_ERR_INVALID_PK;
#else
    /* The portable 12-bit decode yields values in [0,4095]. The sum
     * with 4096 - 3329 fits 13 bits. Its bit 12 detects x >= 3329.
     * Fold all coefficients before branching. The last 32 bytes are rho. */
    unsigned bad = 0;
    mlk_polyvec_frombytes(public_vector, pk);
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 256; ++j) {
            bad |= (unsigned)public_vector->vec[i].coeffs[j] + 767u;
        }
    }
    if ((bad >> 12) != 0) return MLK_ERR_INVALID_PK;
#endif
#if defined(QPN_BATCH_PUBLIC_MATRIX)
    qpn_matrix_and_hash(matrix, digest, pk);
#else
#if defined(QPN_PUBLIC_ARM_SHA3)
    if ((getauxval(AT_HWCAP) & HWCAP_SHA3) != 0) {
        qpn_fill_public_arm(matrix, digest, pk);
        return 0;
    }
#endif
    qpn_public_matrix(matrix, pk + 1152);
    mlk_hash_h(digest, pk, 1184);
#endif
    return 0;
}

/* The sampler starts at |x| <= 2. Each product has magnitude < 2500,
 * so even 7 successive additions stay below 17503. The stage and
 * twiddle order match the portable ML-KEM-768 transform. */
static inline void qpn_peer_forward_stage(int16_t p[256], unsigned len)
{
#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
    qpn_peer_stage_eight(p, len, 0, 0);
#else
    for (unsigned i = 0; i < 128u / len; ++i) {
        const int16_t z = mlk_zetas[128u / len + i];
        for (unsigned k = 2 * i * len; k < (2 * i + 1) * len; ++k) {
            const int16_t a = p[k], b = qpn_peer_split(p[k + len], z);
            p[k] = (int16_t)(a + b);
            p[k + len] = (int16_t)(a - b);
        }
    }
#endif
}

static void qpn_peer_forward(mlk_polyvec *v)
{
    for (unsigned i = 0; i < 3; ++i) {
        int16_t *p = v->vec[i].coeffs;
        qpn_peer_forward_stage(p, 128);
        qpn_peer_forward_stage(p, 64);
        qpn_peer_forward_stage(p, 32);
        qpn_peer_forward_stage(p, 16);
        qpn_peer_forward_stage(p, 8);
        qpn_peer_forward_stage(p, 4);
        qpn_peer_forward_stage(p, 2);
    }
}

#if defined(QPN_PEER_SSE2) && defined(__clang__)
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
#elif (defined(QPN_SCALAR_KECCAK) || defined(QPN_BATCH_PUBLIC_MATRIX)) && !defined(__clang__)
#define QPN_PEER_BYTE_CBD2 1
/* Each byte supplies two consecutive eta=2 coefficients. Adjacent
 * bit sums fit in their original two-bit fields. The two differences
 * lie in [-2,2]. Process independent bytes with no indexed lookups. */
static inline void qpn_peer_cbd2(int16_t p[256], const uint8_t buf[128])
{
    for (unsigned j = 0; j < 128; ++j) {
        const unsigned x = buf[j];
        const unsigned d = (x & 0x55u) + ((x >> 1) & 0x55u);
        p[2*j] = (int16_t)((int)(d & 3u) - (int)((d >> 2) & 3u));
        p[2*j+1] = (int16_t)((int)((d >> 4) & 3u) - (int)(d >> 6));
    }
}
#endif

/* In ML-KEM-768 the two noise distributions coincide. The portable
 * path consumes only nonces 0..6. SHAKE256 absorbs 33 bytes, so byte
 * 33 holds the suffix and byte 135 the final bit. The 128 output bytes
 * for eta=2 require one permutation. Wipe all sampler scratch storage. */
#if MLKEM_K != 3 || MLKEM_ETA1 != 2 || MLKEM_ETA2 != 2
#error The prepared sampler requires ML-KEM-768
#endif
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
static inline __attribute__((always_inline)) void qpn_sample_seven(
    mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2, const uint8_t seed[MLKEM_SYMBYTES])
#else
static void qpn_peer_noise(mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2,
                           const uint8_t seed[MLKEM_SYMBYTES])
#endif
{
    mlk_poly *const out[7] = {&r->vec[0], &r->vec[1], &r->vec[2],
                              &e1->vec[0], &e1->vec[1], &e1->vec[2], e2};
#if defined(QPN_BATCH_PUBLIC_MATRIX)
    /* SHAKE256(seed || nonce, 128). Each input and its padding fit
     * in a single 136-byte rate block. The second group has three
     * outputs. Do not write the fourth lane to a polynomial. */
    MLK_ALIGN uint64_t a[25][4];
    MLK_ALIGN uint64_t block[16];
    for (unsigned first = 0; first < 7; first += 4) {
        mlk_memcpy(block, seed, 32);
        for (unsigned u = 0; u < 4; ++u) {
            for (unsigned j = 0; j < 4; ++j) a[j][u] = block[j];
            a[4][u] = 0x1f00u | (first + u);
            for (unsigned j = 5; j < 25; ++j) a[j][u] = 0;
            a[16][u] = UINT64_C(1) << 63;
        }
        qpn_parallel_permute(a);
        for (unsigned u = 0; u < 4 && first + u < 7; ++u) {
            for (unsigned j = 0; j < 16; ++j) block[j] = a[j][u];
#if defined(QPN_PEER_BYTE_CBD2)
            qpn_peer_cbd2(out[first + u]->coeffs, (const uint8_t *)block);
#else
            MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[first + u], (const uint8_t *)block);
#endif
        }
    }
    mlk_zeroize(block, sizeof(block));
    mlk_zeroize(a, sizeof(a));
#elif defined(QPN_SCALAR_KECCAK)
    MLK_ALIGN uint64_t state[25];
    for (unsigned i = 0; i < 7; ++i) {
        mlk_memcpy(state, seed, 32);
        state[4] = 0x1f00u | i;
        for (unsigned j = 5; j < 25; ++j) state[j] = 0;
        state[16] = UINT64_C(1) << 63;
        qpn_scalar_permute(state);
#if defined(QPN_PEER_BYTE_CBD2)
        qpn_peer_cbd2(out[i]->coeffs, (const uint8_t *)state);
#else
        MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[i], (const uint8_t *)state);
#endif
    }
    mlk_zeroize(state, sizeof(state));
#else
    MLK_ALIGN uint8_t extkey[MLKEM_SYMBYTES + 1];
    MLK_ALIGN uint8_t buf[MLKEM_ETA1 * MLKEM_N / 4];
    mlk_memcpy(extkey, seed, MLKEM_SYMBYTES);
    for (uint8_t i = 0; i < 7; ++i) {
        extkey[MLKEM_SYMBYTES] = i;
        mlk_prf_eta1(buf, extkey);
        MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[i], buf);
    }
    mlk_zeroize(buf, sizeof(buf));
    mlk_zeroize(extkey, sizeof(extkey));
#endif
}

#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
/* Dispatch once per encapsulation, including prepared calls. The ISA
 * test is independent of the seed. Both routes use the same fixed
 * nonce schedule, store the same seven polynomials and wipe scratch. */
__attribute__((target("avx2"), noinline))
static void qpn_peer_noise_wide(mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2,
                                const uint8_t seed[MLKEM_SYMBYTES])
{
    qpn_sample_seven(r, e1, e2, seed);
}

static void qpn_peer_noise(mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2,
                           const uint8_t seed[MLKEM_SYMBYTES])
{
    if (__builtin_cpu_supports("avx2")) {
        qpn_peer_noise_wide(r, e1, e2, seed);
        return;
    }
    qpn_sample_seven(r, e1, e2, seed);
}
#endif
#endif
typedef char qpn_matrix_size[(sizeof(mlk_polymat) == 4608) ? 1 : -1];
typedef char qpn_vector_size[(sizeof(mlk_polyvec) == 1536) ? 1 : -1];

QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_prepare_peer)(
    uint8_t out[6176], const uint8_t ek[1184]);
QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_apply_peer)(
    uint8_t ct[1088], uint8_t ss[32], const uint8_t in[6176], const uint8_t m[32]);

int QPN_MLKEM_BRIDGE(768_prepare_peer)(uint8_t out[6176], const uint8_t ek[1184])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    uint8_t digest[32];
    int rc = qpn_public_expand(&matrix, &public_vector, digest, ek);
    if (rc != 0) return rc;
#else
    uint8_t rho[32];
    int rc = mlk_kem_check_pk(ek, NULL);
    if (rc != 0) return rc;
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&public_vector, rho, ek);
    mlk_gen_matrix(&matrix, rho, 1);
#endif
    mlk_memcpy(out, &matrix, sizeof(matrix));
    mlk_memcpy(out + 4608, &public_vector, sizeof(public_vector));
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    mlk_memcpy(out + 6144, digest, 32);
#else
    mlk_hash_h(out + 6144, ek, 1184);
#endif
    return 0;
}

#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
/* Same signed high-word identity and bounds as qpn_peer_eight. */
__attribute__((target("avx2"), always_inline))
static inline __m256i qpn_peer_sixteen(__m256i x, __m256i z)
{
    const __m256i w = _mm256_mullo_epi16(z, _mm256_set1_epi16(-3327));
    const __m256i t = _mm256_mullo_epi16(x, w);
    return _mm256_sub_epi16(_mm256_mulhi_epi16(x, z),
                             _mm256_mulhi_epi16(t, _mm256_set1_epi16(3329)));
}

/* Same unsigned quotient as qpn_peer_center, shifted by 16 then 10.
 * -30582 is 34954 modulo 65536. No saturation. */
__attribute__((target("avx2"), always_inline))
static inline __m256i qpn_peer_center_sixteen(__m256i x)
{
    const __m256i y = _mm256_add_epi16(x, _mm256_set1_epi16(-30582));
    const __m256i h = _mm256_mulhi_epu16(y, _mm256_set1_epi16(20159));
    const __m256i m = _mm256_sub_epi16(_mm256_srli_epi16(h, 10), _mm256_set1_epi16(10));
    return _mm256_sub_epi16(x, _mm256_mullo_epi16(m, _mm256_set1_epi16(3329)));
}

/* Process 16 butterflies. Below width 16 the low halves hold
 * coefficients from the first 16 inputs and the high halves the
 * next 16. Each half follows qpn_peer_stage_eight. The final
 * permutation restores the original order before both stores. */
__attribute__((target("avx2"), always_inline))
static inline void qpn_peer_stage_sixteen(int16_t p[256], unsigned len,
                                          unsigned inverse, unsigned reduce)
{
#if !defined(__clang__) && __GNUC__ >= 8
#pragma GCC unroll 1
#endif
    for (unsigned base = 0; base < 256; base += (len < 16 ? 32 : 2*len)) {
        const unsigned k = inverse ? 256u/len - 1 - base/(2*len) : 128u/len + base/(2*len);
        const int16_t *roots = inverse ? qpn_peer_root : mlk_zetas;
        const int step = inverse ? -1 : 1;
        const int16_t *t = roots + k;
        __m256i z;
        if (len == 2) {
            __m128i v;
            mlk_memcpy(&v, inverse ? t - 7 : t, 16);
            if (inverse)
                v = _mm_shuffle_epi8(v, _mm_setr_epi8(14,15,12,13,10,11,8,9,6,7,4,5,2,3,0,1));
            z = _mm256_set_m128i(_mm_unpackhi_epi16(v, v), _mm_unpacklo_epi16(v, v));
        } else if (len == 4) {
            const __m128i v = _mm_setr_epi16(t[0], t[0], t[step], t[step],
                                              t[2*step], t[2*step], t[3*step], t[3*step]);
            z = _mm256_set_m128i(_mm_unpackhi_epi16(v, v), _mm_unpacklo_epi16(v, v));
        } else if (len == 8) {
            z = _mm256_set_m128i(_mm_set1_epi16(t[step]), _mm_set1_epi16(t[0]));
        } else {
            z = _mm256_set1_epi16(t[0]);
        }
#if !defined(__clang__) && __GNUC__ >= 8
#pragma GCC unroll 1
#endif
        for (unsigned j = 0; j < len; j += 16) {
            int16_t *lo = p + base + j, *hi = lo + (len < 16 ? 16 : len);
            __m256i a, b;
            mlk_memcpy(&a, lo, 32);
            mlk_memcpy(&b, hi, 32);
            if (len < 16) {
                const __m256i l = _mm256_permute2x128_si256(a, b, 0x20);
                b = _mm256_permute2x128_si256(a, b, 0x31);
                a = l;
            }
            if (len < 8) {
                if (len == 2) {
                    a = _mm256_shuffle_epi32(a, 0xd8);
                    b = _mm256_shuffle_epi32(b, 0xd8);
                }
                const __m256i l = _mm256_unpacklo_epi64(a, b);
                b = _mm256_unpackhi_epi64(a, b);
                a = l;
            }
            if (inverse) {
                const __m256i sum = _mm256_add_epi16(a, b);
                b = qpn_peer_sixteen(_mm256_sub_epi16(b, a), z);
                a = len == 2 ? qpn_peer_sixteen(sum, _mm256_set1_epi16(1441)) :
                    reduce ? qpn_peer_center_sixteen(sum) : sum;
            } else {
                const __m256i v = qpn_peer_sixteen(b, z);
                b = _mm256_sub_epi16(a, v);
                a = _mm256_add_epi16(a, v);
            }
            if (len == 2) {
                const __m256i l = _mm256_unpacklo_epi32(a, b);
                b = _mm256_unpackhi_epi32(a, b);
                a = l;
            } else if (len == 4) {
                const __m256i l = _mm256_unpacklo_epi64(a, b);
                b = _mm256_unpackhi_epi64(a, b);
                a = l;
            }
            if (len < 16) {
                const __m256i l = _mm256_permute2x128_si256(a, b, 0x20);
                b = _mm256_permute2x128_si256(a, b, 0x31);
                a = l;
            }
            mlk_memcpy(lo, &a, 32);
            mlk_memcpy(hi, &b, 32);
        }
    }
}

__attribute__((target("avx2"), noinline))
static void qpn_peer_forward_wide(mlk_polyvec *v)
{
    for (unsigned i = 0; i < 3; ++i) {
        int16_t *p = v->vec[i].coeffs;
        qpn_peer_stage_sixteen(p, 128, 0, 0);
        qpn_peer_stage_sixteen(p, 64, 0, 0);
        qpn_peer_stage_sixteen(p, 32, 0, 0);
        qpn_peer_stage_sixteen(p, 16, 0, 0);
        qpn_peer_stage_sixteen(p, 8, 0, 0);
        qpn_peer_stage_sixteen(p, 4, 0, 0);
        qpn_peer_stage_sixteen(p, 2, 0, 0);
    }
}

__attribute__((target("avx2"), noinline))
static void qpn_peer_inverse_wide(mlk_polyvec *u, mlk_poly *v)
{
    for (unsigned i = 0; i < 4; ++i) {
        int16_t *p = i < 3 ? u->vec[i].coeffs : v->coeffs;
        qpn_peer_stage_sixteen(p, 2, 1, 0);
        qpn_peer_stage_sixteen(p, 4, 1, 0);
        qpn_peer_stage_sixteen(p, 8, 1, 1);
        qpn_peer_stage_sixteen(p, 16, 1, 0);
        qpn_peer_stage_sixteen(p, 32, 1, 0);
        qpn_peer_stage_sixteen(p, 64, 1, 1);
        qpn_peer_stage_sixteen(p, 128, 1, 0);
    }
}

/* Two consecutive groups of qpn_peer_dot_eight. For each pair, select
 * the low and high halves of the even and odd dot products separately.
 * The six signed products sum to at most 6*4095*32768 in magnitude.
 * The correction has the same low half, so subtract only high halves.
 * All three loads fit the row, with the last ending at 1024+480+32. */
__attribute__((target("avx2"), always_inline))
static inline void qpn_peer_dot_sixteen(int16_t dst[256], const unsigned char *a,
                                         unsigned i, const __m256i e[3], const __m256i o[3])
{
    __m256i x, y, z;
    mlk_memcpy(&x, a + 2*i, 32);
    mlk_memcpy(&y, a + 512 + 2*i, 32);
    mlk_memcpy(&z, a + 1024 + 2*i, 32);
    const __m256i ev = _mm256_add_epi32(_mm256_madd_epi16(x, e[0]),
        _mm256_add_epi32(_mm256_madd_epi16(y, e[1]), _mm256_madd_epi16(z, e[2])));
    const __m256i od = _mm256_add_epi32(_mm256_madd_epi16(x, o[0]),
        _mm256_add_epi32(_mm256_madd_epi16(y, o[1]), _mm256_madd_epi16(z, o[2])));
    const __m256i lo = _mm256_blend_epi16(ev, _mm256_slli_epi32(od, 16), 0xaa);
    const __m256i hi = _mm256_blend_epi16(_mm256_srli_epi32(ev, 16), od, 0xaa);
    const __m256i t = _mm256_mullo_epi16(lo, _mm256_set1_epi16(-3327));
    const __m256i value = _mm256_sub_epi16(hi, _mm256_mulhi_epi16(t, _mm256_set1_epi16(3329)));
    mlk_memcpy(dst + i, &value, 32);
}

__attribute__((target("avx2"), noinline))
static void qpn_peer_products_wide(mlk_polyvec *u, mlk_poly *v, const void *matrix,
                                   const void *pk, const mlk_polyvec *r)
{
    const __m256i swap = _mm256_setr_epi8(
        2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13,
        2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13);
    for (unsigned i = 0; i < 256; i += 16) {
        /* One public root per four coefficients. Place +z and -z in
         * the two odd positions, leaving the even positions unchanged. */
        __m128i roots = _mm_setzero_si128();
        mlk_memcpy(&roots, &mlk_zetas[64 + i/4], 8);
        const __m256i dup = _mm256_shuffle_epi8(_mm256_cvtepu16_epi64(roots),
            _mm256_setr_epi8(0,1,0,1,0,1,0,1,8,9,8,9,8,9,8,9,
                             0,1,0,1,0,1,0,1,8,9,8,9,8,9,8,9));
        const __m256i z = _mm256_sign_epi16(dup,
            _mm256_setr_epi16(0,1,0,-1,0,1,0,-1,0,1,0,-1,0,1,0,-1));
        __m256i e[3], o[3];
        for (unsigned j = 0; j < 3; ++j) {
            __m256i x;
            mlk_memcpy(&x, &r->vec[j].coeffs[i], 32);
            o[j] = _mm256_shuffle_epi8(x, swap);
            e[j] = _mm256_blend_epi16(x, qpn_peer_sixteen(x, z), 0xaa);
        }
        for (unsigned j = 0; j < 3; ++j)
            qpn_peer_dot_sixteen(u->vec[j].coeffs, (const unsigned char *)matrix + j*1536, i, e, o);
        qpn_peer_dot_sixteen(v->coeffs, (const unsigned char *)pk, i, e, o);
    }
}
#endif

#if defined(QPN_PEER_SSE2)
/* Read three 512-byte polynomials per public row with fixed-size copies.
 * The last 16-byte load ends at 1024 + 2*248 + 16 = 1536.
 * Each public pair (a0,a1) multiplies (r0,z*r1/R) and (r1,r0).
 * Compute the two signed dot products with one pmaddwd per pair of
 * vectors. Six products sum to at most 6*4095*32768 in magnitude,
 * including the input bounds of the independent portable reference.
 * Interleave their low and high halves before the one Montgomery
 * reduction. As in qpn_peer_eight, the discarded low halves agree. */
static inline void qpn_peer_dot_eight(int16_t dst[256], const unsigned char *a, unsigned i,
                                      __m128i e0, __m128i e1, __m128i e2,
                                      __m128i o0, __m128i o1, __m128i o2)
{
    __m128i x, y, z;
    mlk_memcpy(&x, a + 2*i, 16);
    mlk_memcpy(&y, a + 512 + 2*i, 16);
    mlk_memcpy(&z, a + 1024 + 2*i, 16);
    const __m128i ev = _mm_add_epi32(_mm_madd_epi16(x, e0),
        _mm_add_epi32(_mm_madd_epi16(y, e1), _mm_madd_epi16(z, e2)));
    const __m128i od = _mm_add_epi32(_mm_madd_epi16(x, o0),
        _mm_add_epi32(_mm_madd_epi16(y, o1), _mm_madd_epi16(z, o2)));
    const __m128i mask = _mm_set1_epi32(65535);
    const __m128i lo = _mm_or_si128(_mm_and_si128(ev, mask), _mm_slli_epi32(od, 16));
    const __m128i hi = _mm_or_si128(_mm_srli_epi32(ev, 16), _mm_andnot_si128(mask, od));
    const __m128i t = _mm_mullo_epi16(lo, _mm_set1_epi16(-3327));
    const __m128i value = _mm_sub_epi16(hi, _mm_mulhi_epi16(t, _mm_set1_epi16(3329)));
    mlk_memcpy(dst + i, &value, 16);
}

/* Share three transformed pairs across the four public rows.
 * Each root applies to two consecutive pairs with opposite signs.
 * Only the odd lanes need the root product. No materialized cache. */
static void qpn_peer_products(mlk_polyvec *u, mlk_poly *v, const void *matrix,
                              const void *pk, const mlk_polyvec *r)
{
    for (unsigned i = 0; i < 256; i += 8) {
        const int16_t a = mlk_zetas[64 + i/4], b = mlk_zetas[65 + i/4];
        const __m128i z = _mm_set_epi16((int16_t)-b, 0, b, 0, (int16_t)-a, 0, a, 0);
        __m128i e[3], o[3];
        for (unsigned j = 0; j < 3; ++j) {
            __m128i x;
            mlk_memcpy(&x, &r->vec[j].coeffs[i], 16);
            o[j] = _mm_shufflehi_epi16(_mm_shufflelo_epi16(x, 0xb1), 0xb1);
            e[j] = _mm_or_si128(_mm_and_si128(x, _mm_set1_epi32(65535)), qpn_peer_eight(x, z));
        }
        for (unsigned j = 0; j < 3; ++j)
            qpn_peer_dot_eight(u->vec[j].coeffs, (const unsigned char *)matrix + j*1536, i,
                               e[0], e[1], e[2], o[0], o[1], o[2]);
        qpn_peer_dot_eight(v->coeffs, (const unsigned char *)pk, i,
                           e[0], e[1], e[2], o[0], o[1], o[2]);
    }
}
#elif defined(QPN_PEER_NEON)
/* Deinterleave eight coefficient pairs per vector. The four public
 * rows share r0, r1 and z*r1/R. Accumulate six products in each
 * signed 32-bit lane (6*4095*32768 < 2^31). The low word determines
 * the Montgomery correction, whose upper word is SQDMULH >> 1. */
static inline int16x8_t qpn_peer_finish(int32x4_t l, int32x4_t h)
{
    const int16x8_t x = vreinterpretq_s16_s32(l), y = vreinterpretq_s16_s32(h);
    const uint16x8_t low = vreinterpretq_u16_s16(vuzp1q_s16(x, y));
    const int16x8_t t = vreinterpretq_s16_u16(vmulq_n_u16(low, 62209u));
    return vsubq_s16(vuzp2q_s16(x, y), vshrq_n_s16(vqdmulhq_n_s16(t, 3329), 1));
}

static void qpn_peer_products(mlk_polyvec *u, mlk_poly *v, const mlk_polymat *matrix,
                              const mlk_polyvec *pk, const mlk_polyvec *r)
{
    for (unsigned i = 0; i < 256; i += 16) {
        const int16x4_t roots = vld1_s16(mlk_zetas + 64 + i/4);
        const int16x4x2_t pairs = vzip_s16(roots, vneg_s16(roots));
        const int16x8_t z = vcombine_s16(pairs.val[0], pairs.val[1]);
        int16x8_t even[3], odd[3], rotated[3];
        for (unsigned j = 0; j < 3; ++j) {
            const int16x8x2_t x = vld2q_s16(&r->vec[j].coeffs[i]);
            even[j] = x.val[0];
            odd[j] = x.val[1];
            rotated[j] = qpn_peer_eight(odd[j], z);
        }
        for (unsigned row = 0; row < 4; ++row) {
            const mlk_polyvec *a = row < 3 ? &matrix->vec[row] : pk;
            mlk_poly *dst = row < 3 ? &u->vec[row] : v;
            int32x4_t el = vdupq_n_s32(0), eh = el, ol = el, oh = el;
            for (unsigned j = 0; j < 3; ++j) {
                const int16x8x2_t x = vld2q_s16(&a->vec[j].coeffs[i]);
                const int16x4_t l = vget_low_s16(x.val[0]), h = vget_low_s16(x.val[1]);
                el = vmlal_s16(el, l, vget_low_s16(even[j]));
                eh = vmlal_high_s16(eh, x.val[0], even[j]);
                ol = vmlal_s16(ol, l, vget_low_s16(odd[j]));
                oh = vmlal_high_s16(oh, x.val[0], odd[j]);
                el = vmlal_s16(el, h, vget_low_s16(rotated[j]));
                eh = vmlal_high_s16(eh, x.val[1], rotated[j]);
                ol = vmlal_s16(ol, h, vget_low_s16(even[j]));
                oh = vmlal_high_s16(oh, x.val[1], even[j]);
            }
            int16x8x2_t result;
            result.val[0] = qpn_peer_finish(el, eh);
            result.val[1] = qpn_peer_finish(ol, oh);
            vst2q_s16(&dst->coeffs[i], result);
        }
    }
}
#endif

/* The SSE2 products read unaligned public bytes with fixed-size memcpy.
 * Both byte storage and the object representation of a typed matrix
 * are valid inputs. Other products require aligned objects. */
#if defined(QPN_PEER_SSE2)
typedef void qpn_peer_matrix_input;
typedef void qpn_peer_vector_input;
#else
typedef mlk_polymat qpn_peer_matrix_input;
typedef mlk_polyvec qpn_peer_vector_input;
#endif
static int qpn_peer_encrypt(uint8_t ct[1088], uint8_t ss[32],
                            const qpn_peer_matrix_input *matrix,
                            const qpn_peer_vector_input *public_vector,
                            const uint8_t digest[32], const uint8_t m[32])
{
    struct {
        mlk_polyvec r, e1, u;
        mlk_poly v, e2, msg;
#if !defined(QPN_PEER_SSE2) && !defined(QPN_PEER_NEON)
        mlk_polyvec_mulcache cache;
#endif
        uint8_t input[64], kr[64];
    } w;
    mlk_memcpy(w.input, m, 32);
    mlk_memcpy(w.input + 32, digest, 32);
    mlk_hash_g(w.kr, w.input, 64);
    mlk_poly_frommsg(&w.msg, m);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    qpn_peer_noise(&w.r, &w.e1, &w.e2, w.kr + 32);
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    const int wide = __builtin_cpu_supports("avx2");
    if (wide) qpn_peer_forward_wide(&w.r);
    else
#endif
        qpn_peer_forward(&w.r);
#else
    MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)(&w.r, &w.e1, &w.e2, w.kr + 32);
    mlk_polyvec_ntt(&w.r);
#endif
#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    if (wide) qpn_peer_products_wide(&w.u, &w.v, matrix, public_vector, &w.r);
    else
#endif
        qpn_peer_products(&w.u, &w.v, matrix, public_vector, &w.r);
#else
    mlk_polyvec_mulcache_compute(&w.cache, &w.r);
    MLK_ADD_PARAM_SET(mlk_matvec_mul)(&w.u, matrix, &w.r, &w.cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&w.v, public_vector, &w.r, &w.cache);
#endif
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    if (wide) qpn_peer_inverse_wide(&w.u, &w.v);
    else
#endif
    {
        for (unsigned i = 0; i < MLKEM_K; ++i)
            qpn_peer_inverse(w.u.vec[i].coeffs);
        qpn_peer_inverse(w.v.coeffs);
    }
#else
    mlk_polyvec_invntt_tomont(&w.u);
    mlk_poly_invntt_tomont(&w.v);
#endif
    mlk_polyvec_add(&w.u, &w.e1);
    mlk_poly_add(&w.v, &w.e2);
    mlk_poly_add(&w.v, &w.msg);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qpn_peer_emit_10(ct + i*320, w.u.vec[i].coeffs);
    qpn_peer_emit_4(ct + MLKEM_K*320, w.v.coeffs);
#else
    mlk_polyvec_reduce(&w.u);
    mlk_poly_reduce(&w.v);
    MLK_ADD_PARAM_SET(mlk_pack_ciphertext)(ct, &w.u, &w.v);
#endif
    mlk_memcpy(ss, w.kr, 32);
    mlk_zeroize(&w, sizeof(w));
    return 0;
}

int QPN_MLKEM_BRIDGE(768_apply_peer)(uint8_t ct[1088], uint8_t ss[32],
                                    const uint8_t in[6176], const uint8_t m[32])
{
#if defined(QPN_PEER_SSE2)
    return qpn_peer_encrypt(ct, ss, in, in + 4608, in + 6144, m);
#else
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    mlk_memcpy(&matrix, in, sizeof(matrix));
    mlk_memcpy(&public_vector, in + 4608, sizeof(public_vector));
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, in + 6144, m);
#endif
}

/* Only the baseline build provides the common SHA3-256 entry points.
 * No AVX requirement may leak into the portable caller. */
#if !defined(QPN_MLKEM_BUILD_NATIVE_X86_64)
/* The selection depends only on the CPU. BMI1 uses general-purpose
 * registers and does not require AVX, OSXSAVE or BMI2. */
#if defined(QPN_MLKEM_PEER_BMI)
QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_permute_bmi)(uint64_t state[25]);
#endif

static inline void qpn_peer_permute(uint64_t state[25])
{
#if defined(QPN_MLKEM_PEER_BMI)
    if (__builtin_cpu_supports("bmi")) {
        QPN_MLKEM_BRIDGE(peer_permute_bmi)(state);
        return;
    }
#endif
    mlk_keccakf1600_permute(state);
}

QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_absorb)(
    uint64_t state[25], unsigned pos, const uint8_t *data, size_t len);
QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_finish)(
    uint64_t state[25], unsigned pos, uint8_t out[32]);
void QPN_MLKEM_BRIDGE(peer_absorb)(uint64_t state[25], unsigned pos,
                                  const uint8_t *data, size_t len)
{
    while (len != 0) {
        unsigned take = len < 136u - pos ? (unsigned)len : 136u - pos;
        mlk_keccakf1600_xor_bytes(state, data, pos, take);
        pos += take;
        data += take;
        len -= take;
        if (pos == 136u) {
            qpn_peer_permute(state);
            pos = 0;
        }
    }
}
void QPN_MLKEM_BRIDGE(peer_finish)(uint64_t state[25], unsigned pos, uint8_t out[32])
{
    const uint8_t domain = 0x06, end = 0x80;
    mlk_keccakf1600_xor_bytes(state, &domain, pos, 1);
    mlk_keccakf1600_xor_bytes(state, &end, 135, 1);
    qpn_peer_permute(state);
    mlk_keccakf1600_extract_bytes(state, out, 0, 32);
    mlk_zeroize(state, 25 * sizeof(uint64_t));
}
#endif
