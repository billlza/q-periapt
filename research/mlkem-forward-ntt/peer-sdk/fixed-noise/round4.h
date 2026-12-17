/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private ML-KEM-768 extension for the mlkem-native 2.1.0 SCU.
 * Retain only public values. Copy into typed, correctly aligned objects
 * before arithmetic. Rust keeps the opaque bytes private and tier-bound.
 */
#include "src/fips202/keccakf1600.h"
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
#include "peer_pack.h"
#include "peer_inverse.h"

#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error This implementation only supports ML-KEM-768
#endif
#ifdef MLK_USE_NATIVE_NTT_CUSTOM_ORDER
#error This implementation requires the portable coefficient order
#endif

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
        n += (unsigned)(x0 < 3329u);
        r[n] = (int16_t)x1;
        n += (unsigned)(x1 < 3329u);
        r[n] = (int16_t)x2;
        n += (unsigned)(x2 < 3329u);
        r[n] = (int16_t)x3;
        n += (unsigned)(x3 < 3329u);
        r[n] = (int16_t)x4;
        n += (unsigned)(x4 < 3329u);
        r[n] = (int16_t)x5;
        n += (unsigned)(x5 < 3329u);
        r[n] = (int16_t)x6;
        n += (unsigned)(x6 < 3329u);
        r[n] = (int16_t)x7;
        n += (unsigned)(x7 < 3329u);
        s += 12;
        bytes -= 12;
    }
    while (bytes >= 3 && n < 256) {
        unsigned a = (unsigned)s[0] | (((unsigned)s[1] & 15u) << 8);
        unsigned b = ((unsigned)s[1] >> 4) | ((unsigned)s[2] << 4);
        r[n] = (int16_t)a;
        n += (unsigned)(a < 3329u);
        if (n == 256) break;
        r[n] = (int16_t)b;
        n += (unsigned)(b < 3329u);
        bytes -= 3;
        s += 3;
    }
    return n;
}

#if defined(MLK_SYS_LITTLE_ENDIAN)
/* Keccak-f[1600] round constants, in the order used by mlkem-native. */
static const uint64_t qpn_round[24] = {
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

static void qpn_one_permute(uint64_t a[25])
{
    for (unsigned rnd = 0; rnd < 24; rnd += 4) {
        {
        const uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
        const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
        const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
        const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
        const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
        const uint64_t b0 = (a[0] ^ d0);
        const uint64_t b10 = (((a[1] ^ d1) << 1) | ((a[1] ^ d1) >> 63));
        const uint64_t b20 = (((a[2] ^ d2) << 62) | ((a[2] ^ d2) >> 2));
        const uint64_t b5 = (((a[3] ^ d3) << 28) | ((a[3] ^ d3) >> 36));
        const uint64_t b15 = (((a[4] ^ d4) << 27) | ((a[4] ^ d4) >> 37));
        const uint64_t b16 = (((a[5] ^ d0) << 36) | ((a[5] ^ d0) >> 28));
        const uint64_t b1 = (((a[6] ^ d1) << 44) | ((a[6] ^ d1) >> 20));
        const uint64_t b11 = (((a[7] ^ d2) << 6) | ((a[7] ^ d2) >> 58));
        const uint64_t b21 = (((a[8] ^ d3) << 55) | ((a[8] ^ d3) >> 9));
        const uint64_t b6 = (((a[9] ^ d4) << 20) | ((a[9] ^ d4) >> 44));
        const uint64_t b7 = (((a[10] ^ d0) << 3) | ((a[10] ^ d0) >> 61));
        const uint64_t b17 = (((a[11] ^ d1) << 10) | ((a[11] ^ d1) >> 54));
        const uint64_t b2 = (((a[12] ^ d2) << 43) | ((a[12] ^ d2) >> 21));
        const uint64_t b12 = (((a[13] ^ d3) << 25) | ((a[13] ^ d3) >> 39));
        const uint64_t b22 = (((a[14] ^ d4) << 39) | ((a[14] ^ d4) >> 25));
        const uint64_t b23 = (((a[15] ^ d0) << 41) | ((a[15] ^ d0) >> 23));
        const uint64_t b8 = (((a[16] ^ d1) << 45) | ((a[16] ^ d1) >> 19));
        const uint64_t b18 = (((a[17] ^ d2) << 15) | ((a[17] ^ d2) >> 49));
        const uint64_t b3 = (((a[18] ^ d3) << 21) | ((a[18] ^ d3) >> 43));
        const uint64_t b13 = (((a[19] ^ d4) << 8) | ((a[19] ^ d4) >> 56));
        const uint64_t b14 = (((a[20] ^ d0) << 18) | ((a[20] ^ d0) >> 46));
        const uint64_t b24 = (((a[21] ^ d1) << 2) | ((a[21] ^ d1) >> 62));
        const uint64_t b9 = (((a[22] ^ d2) << 61) | ((a[22] ^ d2) >> 3));
        const uint64_t b19 = (((a[23] ^ d3) << 56) | ((a[23] ^ d3) >> 8));
        const uint64_t b4 = (((a[24] ^ d4) << 14) | ((a[24] ^ d4) >> 50));
        a[0] = b0 ^ ((~b1) & b2) ^ qpn_round[rnd + 0];
        a[1] = b1 ^ ((~b2) & b3);
        a[2] = b2 ^ ((~b3) & b4);
        a[3] = b3 ^ ((~b4) & b0);
        a[4] = b4 ^ ((~b0) & b1);
        a[5] = b5 ^ ((~b6) & b7);
        a[6] = b6 ^ ((~b7) & b8);
        a[7] = b7 ^ ((~b8) & b9);
        a[8] = b8 ^ ((~b9) & b5);
        a[9] = b9 ^ ((~b5) & b6);
        a[10] = b10 ^ ((~b11) & b12);
        a[11] = b11 ^ ((~b12) & b13);
        a[12] = b12 ^ ((~b13) & b14);
        a[13] = b13 ^ ((~b14) & b10);
        a[14] = b14 ^ ((~b10) & b11);
        a[15] = b15 ^ ((~b16) & b17);
        a[16] = b16 ^ ((~b17) & b18);
        a[17] = b17 ^ ((~b18) & b19);
        a[18] = b18 ^ ((~b19) & b15);
        a[19] = b19 ^ ((~b15) & b16);
        a[20] = b20 ^ ((~b21) & b22);
        a[21] = b21 ^ ((~b22) & b23);
        a[22] = b22 ^ ((~b23) & b24);
        a[23] = b23 ^ ((~b24) & b20);
        a[24] = b24 ^ ((~b20) & b21);
        }
        {
        const uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
        const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
        const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
        const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
        const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
        const uint64_t b0 = (a[0] ^ d0);
        const uint64_t b10 = (((a[1] ^ d1) << 1) | ((a[1] ^ d1) >> 63));
        const uint64_t b20 = (((a[2] ^ d2) << 62) | ((a[2] ^ d2) >> 2));
        const uint64_t b5 = (((a[3] ^ d3) << 28) | ((a[3] ^ d3) >> 36));
        const uint64_t b15 = (((a[4] ^ d4) << 27) | ((a[4] ^ d4) >> 37));
        const uint64_t b16 = (((a[5] ^ d0) << 36) | ((a[5] ^ d0) >> 28));
        const uint64_t b1 = (((a[6] ^ d1) << 44) | ((a[6] ^ d1) >> 20));
        const uint64_t b11 = (((a[7] ^ d2) << 6) | ((a[7] ^ d2) >> 58));
        const uint64_t b21 = (((a[8] ^ d3) << 55) | ((a[8] ^ d3) >> 9));
        const uint64_t b6 = (((a[9] ^ d4) << 20) | ((a[9] ^ d4) >> 44));
        const uint64_t b7 = (((a[10] ^ d0) << 3) | ((a[10] ^ d0) >> 61));
        const uint64_t b17 = (((a[11] ^ d1) << 10) | ((a[11] ^ d1) >> 54));
        const uint64_t b2 = (((a[12] ^ d2) << 43) | ((a[12] ^ d2) >> 21));
        const uint64_t b12 = (((a[13] ^ d3) << 25) | ((a[13] ^ d3) >> 39));
        const uint64_t b22 = (((a[14] ^ d4) << 39) | ((a[14] ^ d4) >> 25));
        const uint64_t b23 = (((a[15] ^ d0) << 41) | ((a[15] ^ d0) >> 23));
        const uint64_t b8 = (((a[16] ^ d1) << 45) | ((a[16] ^ d1) >> 19));
        const uint64_t b18 = (((a[17] ^ d2) << 15) | ((a[17] ^ d2) >> 49));
        const uint64_t b3 = (((a[18] ^ d3) << 21) | ((a[18] ^ d3) >> 43));
        const uint64_t b13 = (((a[19] ^ d4) << 8) | ((a[19] ^ d4) >> 56));
        const uint64_t b14 = (((a[20] ^ d0) << 18) | ((a[20] ^ d0) >> 46));
        const uint64_t b24 = (((a[21] ^ d1) << 2) | ((a[21] ^ d1) >> 62));
        const uint64_t b9 = (((a[22] ^ d2) << 61) | ((a[22] ^ d2) >> 3));
        const uint64_t b19 = (((a[23] ^ d3) << 56) | ((a[23] ^ d3) >> 8));
        const uint64_t b4 = (((a[24] ^ d4) << 14) | ((a[24] ^ d4) >> 50));
        a[0] = b0 ^ ((~b1) & b2) ^ qpn_round[rnd + 1];
        a[1] = b1 ^ ((~b2) & b3);
        a[2] = b2 ^ ((~b3) & b4);
        a[3] = b3 ^ ((~b4) & b0);
        a[4] = b4 ^ ((~b0) & b1);
        a[5] = b5 ^ ((~b6) & b7);
        a[6] = b6 ^ ((~b7) & b8);
        a[7] = b7 ^ ((~b8) & b9);
        a[8] = b8 ^ ((~b9) & b5);
        a[9] = b9 ^ ((~b5) & b6);
        a[10] = b10 ^ ((~b11) & b12);
        a[11] = b11 ^ ((~b12) & b13);
        a[12] = b12 ^ ((~b13) & b14);
        a[13] = b13 ^ ((~b14) & b10);
        a[14] = b14 ^ ((~b10) & b11);
        a[15] = b15 ^ ((~b16) & b17);
        a[16] = b16 ^ ((~b17) & b18);
        a[17] = b17 ^ ((~b18) & b19);
        a[18] = b18 ^ ((~b19) & b15);
        a[19] = b19 ^ ((~b15) & b16);
        a[20] = b20 ^ ((~b21) & b22);
        a[21] = b21 ^ ((~b22) & b23);
        a[22] = b22 ^ ((~b23) & b24);
        a[23] = b23 ^ ((~b24) & b20);
        a[24] = b24 ^ ((~b20) & b21);
        }
        {
        const uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
        const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
        const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
        const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
        const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
        const uint64_t b0 = (a[0] ^ d0);
        const uint64_t b10 = (((a[1] ^ d1) << 1) | ((a[1] ^ d1) >> 63));
        const uint64_t b20 = (((a[2] ^ d2) << 62) | ((a[2] ^ d2) >> 2));
        const uint64_t b5 = (((a[3] ^ d3) << 28) | ((a[3] ^ d3) >> 36));
        const uint64_t b15 = (((a[4] ^ d4) << 27) | ((a[4] ^ d4) >> 37));
        const uint64_t b16 = (((a[5] ^ d0) << 36) | ((a[5] ^ d0) >> 28));
        const uint64_t b1 = (((a[6] ^ d1) << 44) | ((a[6] ^ d1) >> 20));
        const uint64_t b11 = (((a[7] ^ d2) << 6) | ((a[7] ^ d2) >> 58));
        const uint64_t b21 = (((a[8] ^ d3) << 55) | ((a[8] ^ d3) >> 9));
        const uint64_t b6 = (((a[9] ^ d4) << 20) | ((a[9] ^ d4) >> 44));
        const uint64_t b7 = (((a[10] ^ d0) << 3) | ((a[10] ^ d0) >> 61));
        const uint64_t b17 = (((a[11] ^ d1) << 10) | ((a[11] ^ d1) >> 54));
        const uint64_t b2 = (((a[12] ^ d2) << 43) | ((a[12] ^ d2) >> 21));
        const uint64_t b12 = (((a[13] ^ d3) << 25) | ((a[13] ^ d3) >> 39));
        const uint64_t b22 = (((a[14] ^ d4) << 39) | ((a[14] ^ d4) >> 25));
        const uint64_t b23 = (((a[15] ^ d0) << 41) | ((a[15] ^ d0) >> 23));
        const uint64_t b8 = (((a[16] ^ d1) << 45) | ((a[16] ^ d1) >> 19));
        const uint64_t b18 = (((a[17] ^ d2) << 15) | ((a[17] ^ d2) >> 49));
        const uint64_t b3 = (((a[18] ^ d3) << 21) | ((a[18] ^ d3) >> 43));
        const uint64_t b13 = (((a[19] ^ d4) << 8) | ((a[19] ^ d4) >> 56));
        const uint64_t b14 = (((a[20] ^ d0) << 18) | ((a[20] ^ d0) >> 46));
        const uint64_t b24 = (((a[21] ^ d1) << 2) | ((a[21] ^ d1) >> 62));
        const uint64_t b9 = (((a[22] ^ d2) << 61) | ((a[22] ^ d2) >> 3));
        const uint64_t b19 = (((a[23] ^ d3) << 56) | ((a[23] ^ d3) >> 8));
        const uint64_t b4 = (((a[24] ^ d4) << 14) | ((a[24] ^ d4) >> 50));
        a[0] = b0 ^ ((~b1) & b2) ^ qpn_round[rnd + 2];
        a[1] = b1 ^ ((~b2) & b3);
        a[2] = b2 ^ ((~b3) & b4);
        a[3] = b3 ^ ((~b4) & b0);
        a[4] = b4 ^ ((~b0) & b1);
        a[5] = b5 ^ ((~b6) & b7);
        a[6] = b6 ^ ((~b7) & b8);
        a[7] = b7 ^ ((~b8) & b9);
        a[8] = b8 ^ ((~b9) & b5);
        a[9] = b9 ^ ((~b5) & b6);
        a[10] = b10 ^ ((~b11) & b12);
        a[11] = b11 ^ ((~b12) & b13);
        a[12] = b12 ^ ((~b13) & b14);
        a[13] = b13 ^ ((~b14) & b10);
        a[14] = b14 ^ ((~b10) & b11);
        a[15] = b15 ^ ((~b16) & b17);
        a[16] = b16 ^ ((~b17) & b18);
        a[17] = b17 ^ ((~b18) & b19);
        a[18] = b18 ^ ((~b19) & b15);
        a[19] = b19 ^ ((~b15) & b16);
        a[20] = b20 ^ ((~b21) & b22);
        a[21] = b21 ^ ((~b22) & b23);
        a[22] = b22 ^ ((~b23) & b24);
        a[23] = b23 ^ ((~b24) & b20);
        a[24] = b24 ^ ((~b20) & b21);
        }
        {
        const uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
        const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
        const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
        const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
        const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
        const uint64_t b0 = (a[0] ^ d0);
        const uint64_t b10 = (((a[1] ^ d1) << 1) | ((a[1] ^ d1) >> 63));
        const uint64_t b20 = (((a[2] ^ d2) << 62) | ((a[2] ^ d2) >> 2));
        const uint64_t b5 = (((a[3] ^ d3) << 28) | ((a[3] ^ d3) >> 36));
        const uint64_t b15 = (((a[4] ^ d4) << 27) | ((a[4] ^ d4) >> 37));
        const uint64_t b16 = (((a[5] ^ d0) << 36) | ((a[5] ^ d0) >> 28));
        const uint64_t b1 = (((a[6] ^ d1) << 44) | ((a[6] ^ d1) >> 20));
        const uint64_t b11 = (((a[7] ^ d2) << 6) | ((a[7] ^ d2) >> 58));
        const uint64_t b21 = (((a[8] ^ d3) << 55) | ((a[8] ^ d3) >> 9));
        const uint64_t b6 = (((a[9] ^ d4) << 20) | ((a[9] ^ d4) >> 44));
        const uint64_t b7 = (((a[10] ^ d0) << 3) | ((a[10] ^ d0) >> 61));
        const uint64_t b17 = (((a[11] ^ d1) << 10) | ((a[11] ^ d1) >> 54));
        const uint64_t b2 = (((a[12] ^ d2) << 43) | ((a[12] ^ d2) >> 21));
        const uint64_t b12 = (((a[13] ^ d3) << 25) | ((a[13] ^ d3) >> 39));
        const uint64_t b22 = (((a[14] ^ d4) << 39) | ((a[14] ^ d4) >> 25));
        const uint64_t b23 = (((a[15] ^ d0) << 41) | ((a[15] ^ d0) >> 23));
        const uint64_t b8 = (((a[16] ^ d1) << 45) | ((a[16] ^ d1) >> 19));
        const uint64_t b18 = (((a[17] ^ d2) << 15) | ((a[17] ^ d2) >> 49));
        const uint64_t b3 = (((a[18] ^ d3) << 21) | ((a[18] ^ d3) >> 43));
        const uint64_t b13 = (((a[19] ^ d4) << 8) | ((a[19] ^ d4) >> 56));
        const uint64_t b14 = (((a[20] ^ d0) << 18) | ((a[20] ^ d0) >> 46));
        const uint64_t b24 = (((a[21] ^ d1) << 2) | ((a[21] ^ d1) >> 62));
        const uint64_t b9 = (((a[22] ^ d2) << 61) | ((a[22] ^ d2) >> 3));
        const uint64_t b19 = (((a[23] ^ d3) << 56) | ((a[23] ^ d3) >> 8));
        const uint64_t b4 = (((a[24] ^ d4) << 14) | ((a[24] ^ d4) >> 50));
        a[0] = b0 ^ ((~b1) & b2) ^ qpn_round[rnd + 3];
        a[1] = b1 ^ ((~b2) & b3);
        a[2] = b2 ^ ((~b3) & b4);
        a[3] = b3 ^ ((~b4) & b0);
        a[4] = b4 ^ ((~b0) & b1);
        a[5] = b5 ^ ((~b6) & b7);
        a[6] = b6 ^ ((~b7) & b8);
        a[7] = b7 ^ ((~b8) & b9);
        a[8] = b8 ^ ((~b9) & b5);
        a[9] = b9 ^ ((~b5) & b6);
        a[10] = b10 ^ ((~b11) & b12);
        a[11] = b11 ^ ((~b12) & b13);
        a[12] = b12 ^ ((~b13) & b14);
        a[13] = b13 ^ ((~b14) & b10);
        a[14] = b14 ^ ((~b10) & b11);
        a[15] = b15 ^ ((~b16) & b17);
        a[16] = b16 ^ ((~b17) & b18);
        a[17] = b17 ^ ((~b18) & b19);
        a[18] = b18 ^ ((~b19) & b15);
        a[19] = b19 ^ ((~b15) & b16);
        a[20] = b20 ^ ((~b21) & b22);
        a[21] = b21 ^ ((~b22) & b23);
        a[22] = b22 ^ ((~b23) & b24);
        a[23] = b23 ^ ((~b24) & b20);
        a[24] = b24 ^ ((~b20) & b21);
        }
    }
}

/* Four independent public SHAKE states. Compilers can vectorize
 * across the four columns without ISA-specific source or extra flags.
 * The scalar loop is faster on the measured AArch64 targets. */
#if defined(__linux__) && defined(__x86_64__) && defined(__SSE2__) && \
    defined(__GNUC__) && defined(__OPTIMIZE__) && !defined(__OPTIMIZE_SIZE__)
#define QPN_BATCH_PUBLIC_MATRIX 1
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

/* a[x + 5*y][lane] holds position (x,y) of one independent state.
 * Rho and pi map (x,y) to (y, 2*x+3*y mod 5). Read all 25 positions
 * before chi updates the same lane. */
static void qpn_parallel_permute(uint64_t a[25][4])
{
    for (unsigned rnd = 0; rnd < 24; ++rnd) {
        for (unsigned lane = 0; lane < 4; ++lane) {
            const uint64_t c0 = a[0][lane] ^ a[5][lane] ^ a[10][lane] ^ a[15][lane] ^ a[20][lane];
            const uint64_t c1 = a[1][lane] ^ a[6][lane] ^ a[11][lane] ^ a[16][lane] ^ a[21][lane];
            const uint64_t c2 = a[2][lane] ^ a[7][lane] ^ a[12][lane] ^ a[17][lane] ^ a[22][lane];
            const uint64_t c3 = a[3][lane] ^ a[8][lane] ^ a[13][lane] ^ a[18][lane] ^ a[23][lane];
            const uint64_t c4 = a[4][lane] ^ a[9][lane] ^ a[14][lane] ^ a[19][lane] ^ a[24][lane];
            const uint64_t d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
            const uint64_t d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
            const uint64_t d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
            const uint64_t d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
            const uint64_t d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
            const uint64_t b0 = (a[0][lane] ^ d0);
            const uint64_t b10 = (((a[1][lane] ^ d1) << 1) | ((a[1][lane] ^ d1) >> 63));
            const uint64_t b20 = (((a[2][lane] ^ d2) << 62) | ((a[2][lane] ^ d2) >> 2));
            const uint64_t b5 = (((a[3][lane] ^ d3) << 28) | ((a[3][lane] ^ d3) >> 36));
            const uint64_t b15 = (((a[4][lane] ^ d4) << 27) | ((a[4][lane] ^ d4) >> 37));
            const uint64_t b16 = (((a[5][lane] ^ d0) << 36) | ((a[5][lane] ^ d0) >> 28));
            const uint64_t b1 = (((a[6][lane] ^ d1) << 44) | ((a[6][lane] ^ d1) >> 20));
            const uint64_t b11 = (((a[7][lane] ^ d2) << 6) | ((a[7][lane] ^ d2) >> 58));
            const uint64_t b21 = (((a[8][lane] ^ d3) << 55) | ((a[8][lane] ^ d3) >> 9));
            const uint64_t b6 = (((a[9][lane] ^ d4) << 20) | ((a[9][lane] ^ d4) >> 44));
            const uint64_t b7 = (((a[10][lane] ^ d0) << 3) | ((a[10][lane] ^ d0) >> 61));
            const uint64_t b17 = (((a[11][lane] ^ d1) << 10) | ((a[11][lane] ^ d1) >> 54));
            const uint64_t b2 = (((a[12][lane] ^ d2) << 43) | ((a[12][lane] ^ d2) >> 21));
            const uint64_t b12 = (((a[13][lane] ^ d3) << 25) | ((a[13][lane] ^ d3) >> 39));
            const uint64_t b22 = (((a[14][lane] ^ d4) << 39) | ((a[14][lane] ^ d4) >> 25));
            const uint64_t b23 = (((a[15][lane] ^ d0) << 41) | ((a[15][lane] ^ d0) >> 23));
            const uint64_t b8 = (((a[16][lane] ^ d1) << 45) | ((a[16][lane] ^ d1) >> 19));
            const uint64_t b18 = (((a[17][lane] ^ d2) << 15) | ((a[17][lane] ^ d2) >> 49));
            const uint64_t b3 = (((a[18][lane] ^ d3) << 21) | ((a[18][lane] ^ d3) >> 43));
            const uint64_t b13 = (((a[19][lane] ^ d4) << 8) | ((a[19][lane] ^ d4) >> 56));
            const uint64_t b14 = (((a[20][lane] ^ d0) << 18) | ((a[20][lane] ^ d0) >> 46));
            const uint64_t b24 = (((a[21][lane] ^ d1) << 2) | ((a[21][lane] ^ d1) >> 62));
            const uint64_t b9 = (((a[22][lane] ^ d2) << 61) | ((a[22][lane] ^ d2) >> 3));
            const uint64_t b19 = (((a[23][lane] ^ d3) << 56) | ((a[23][lane] ^ d3) >> 8));
            const uint64_t b4 = (((a[24][lane] ^ d4) << 14) | ((a[24][lane] ^ d4) >> 50));
            a[0][lane] = b0 ^ ((~b1) & b2) ^ qpn_piota[rnd];
            a[1][lane] = b1 ^ ((~b2) & b3);
            a[2][lane] = b2 ^ ((~b3) & b4);
            a[3][lane] = b3 ^ ((~b4) & b0);
            a[4][lane] = b4 ^ ((~b0) & b1);
            a[5][lane] = b5 ^ ((~b6) & b7);
            a[6][lane] = b6 ^ ((~b7) & b8);
            a[7][lane] = b7 ^ ((~b8) & b9);
            a[8][lane] = b8 ^ ((~b9) & b5);
            a[9][lane] = b9 ^ ((~b5) & b6);
            a[10][lane] = b10 ^ ((~b11) & b12);
            a[11][lane] = b11 ^ ((~b12) & b13);
            a[12][lane] = b12 ^ ((~b13) & b14);
            a[13][lane] = b13 ^ ((~b14) & b10);
            a[14][lane] = b14 ^ ((~b10) & b11);
            a[15][lane] = b15 ^ ((~b16) & b17);
            a[16][lane] = b16 ^ ((~b17) & b18);
            a[17][lane] = b17 ^ ((~b18) & b19);
            a[18][lane] = b18 ^ ((~b19) & b15);
            a[19][lane] = b19 ^ ((~b15) & b16);
            a[20][lane] = b20 ^ ((~b21) & b22);
            a[21][lane] = b21 ^ ((~b22) & b23);
            a[22][lane] = b22 ^ ((~b23) & b24);
            a[23][lane] = b23 ^ ((~b24) & b20);
            a[24][lane] = b24 ^ ((~b20) & b21);
        }
    }
}

/* The first three rate blocks supply 336 candidates per polynomial.
 * Save all 25 words for any stream needing an additional permutation. */
static void qpn_public_block(mlk_polymat *out, const uint8_t rho[32], unsigned first)
{
    MLK_ALIGN uint64_t state[25];
    MLK_ALIGN uint64_t a[25][4];
    unsigned used[4] = {0};
    int16_t *poly[4];
    mlk_memcpy(state, rho, 32);
    for (unsigned u = 0; u < 4; ++u) {
        const unsigned index = first + u;
        poly[u] = out->vec[index/3].vec[index%3].coeffs;
        for (unsigned j = 0; j < 4; ++j) a[j][u] = state[j];
        a[4][u] = 0x1f0000u | (index/3) | ((index%3) << 8);
        for (unsigned j = 5; j < 25; ++j) a[j][u] = 0;
        a[20][u] = UINT64_C(1) << 63;
    }
    for (unsigned k = 0; k < 3; ++k) {
        qpn_parallel_permute(a);
        for (unsigned u = 0; u < 4; ++u) {
            for (unsigned j = 0; j < 21; ++j) state[j] = a[j][u];
            used[u] = qpn_collect_public(poly[u], used[u], (const uint8_t *)state, MLK_XOF_RATE);
        }
    }
    for (unsigned u = 0; u < 4; ++u) {
        if (used[u] == 256) continue;
        for (unsigned j = 0; j < 25; ++j) state[j] = a[j][u];
        do {
            qpn_one_permute(state);
            used[u] = qpn_collect_public(poly[u], used[u], (const uint8_t *)state, MLK_XOF_RATE);
        } while (used[u] < 256);
    }
    mlk_zeroize(a, sizeof(a));
    mlk_zeroize(state, sizeof(state));
}
#endif

/* SHAKE128 on exactly rho || row || column. The SHAKE suffix 0x1f
 * follows byte 33 and the last rate bit is bit 63 of lane 20.
 * Rejection counts and additional squeezes depend only on public rho. */
static void qpn_public_matrix(mlk_polymat *out, const uint8_t rho[32])
{
    MLK_ALIGN uint64_t state[25];
    unsigned i = 0;
#if defined(QPN_BATCH_PUBLIC_MATRIX)
    qpn_public_block(out, rho, 0);
    qpn_public_block(out, rho, 4);
    i = 8;
#endif
    for (; i < 9; ++i) {
        int16_t *r = out->vec[i/3].vec[i%3].coeffs;
        mlk_memcpy(state, rho, 32);
        for (unsigned j = 5; j < 25; ++j) state[j] = 0;
        state[4] = 0x1f0000u | (i/3) | ((i%3) << 8);
        state[20] = UINT64_C(1) << 63;
        unsigned n = 0;
        do {
            qpn_one_permute(state);
            n = qpn_collect_public(r, n, (const uint8_t *)state, MLK_XOF_RATE);
        } while (n < 256);
    }
    mlk_zeroize(state, sizeof(state));
}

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

static int qpn_public_expand(mlk_polymat *matrix, mlk_polyvec *public_vector,
                             uint8_t digest[32], const uint8_t pk[1184])
{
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
    qpn_public_matrix(matrix, pk + 1152);
    mlk_hash_h(digest, pk, 1184);
    return 0;
}

/* The sampler starts at |x| <= 2. Each product has magnitude < 2500,
 * so even 7 successive additions stay below 17503. The stage and
 * twiddle order match the portable ML-KEM-768 transform. */
static inline void qpn_peer_forward_stage(int16_t p[256], unsigned len)
{
    for (unsigned i = 0; i < 128u / len; ++i) {
        const int16_t z = mlk_zetas[128u / len + i];
        for (unsigned k = 2 * i * len; k < (2 * i + 1) * len; ++k) {
            const int16_t a = p[k], b = qpn_peer_split(p[k + len], z);
            p[k] = (int16_t)(a + b);
            p[k + len] = (int16_t)(a - b);
        }
    }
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

/* In ML-KEM-768 the two noise distributions coincide. The portable
 * four-way SHAKE computes a discarded fourth output for nonces 0..2.
 * Reuse one aligned scratch area and sample precisely nonces 0..6.
 * Leave the native four-way implementations on their original schedule. */
#if MLKEM_K != 3 || MLKEM_ETA1 != 2 || MLKEM_ETA2 != 2
#error The prepared sampler requires ML-KEM-768
#endif
static void qpn_peer_noise(mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2,
                           const uint8_t seed[MLKEM_SYMBYTES])
{
    mlk_poly *const out[7] = {&r->vec[0], &r->vec[1], &r->vec[2],
                              &e1->vec[0], &e1->vec[1], &e1->vec[2], e2};
#if defined(MLK_SYS_LITTLE_ENDIAN)
    MLK_ALIGN uint64_t state[25];
    for (unsigned i = 0; i < 7; ++i) {
        mlk_memcpy(state, seed, 32);
        state[4] = 0x1f00u | i;
        for (unsigned j = 5; j < 25; ++j) state[j] = 0;
        state[16] = UINT64_C(1) << 63;
        qpn_one_permute(state);
        MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[i], (const uint8_t *)state);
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

/* Both callers supply aligned public objects and a validated key digest.
 * Only the prepared path crosses the opaque byte-storage boundary. */
static int qpn_peer_encrypt(uint8_t ct[1088], uint8_t ss[32],
                            const mlk_polymat *matrix, const mlk_polyvec *public_vector,
                            const uint8_t digest[32], const uint8_t m[32])
{
    struct {
        mlk_polyvec r, e1, u;
        mlk_poly v, e2, msg;
        mlk_polyvec_mulcache cache;
        uint8_t input[64], kr[64];
    } w;
    mlk_memcpy(w.input, m, 32);
    mlk_memcpy(w.input + 32, digest, 32);
    mlk_hash_g(w.kr, w.input, 64);
    mlk_poly_frommsg(&w.msg, m);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    qpn_peer_noise(&w.r, &w.e1, &w.e2, w.kr + 32);
    qpn_peer_forward(&w.r);
#else
    MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)(&w.r, &w.e1, &w.e2, w.kr + 32);
    mlk_polyvec_ntt(&w.r);
#endif
    mlk_polyvec_mulcache_compute(&w.cache, &w.r);
    MLK_ADD_PARAM_SET(mlk_matvec_mul)(&w.u, matrix, &w.r, &w.cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&w.v, public_vector, &w.r, &w.cache);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qpn_peer_inverse(w.u.vec[i].coeffs);
    qpn_peer_inverse(w.v.coeffs);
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
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    mlk_memcpy(&matrix, in, sizeof(matrix));
    mlk_memcpy(&public_vector, in + 4608, sizeof(public_vector));
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, in + 6144, m);
}

/* Only the baseline build provides the common SHA3-256 entry points.
 * No AVX requirement may leak into the portable caller. */
#if !defined(QPN_MLKEM_BUILD_NATIVE_X86_64)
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
            mlk_keccakf1600_permute(state);
            pos = 0;
        }
    }
}
void QPN_MLKEM_BRIDGE(peer_finish)(uint64_t state[25], unsigned pos, uint8_t out[32])
{
    const uint8_t domain = 0x06, end = 0x80;
    mlk_keccakf1600_xor_bytes(state, &domain, pos, 1);
    mlk_keccakf1600_xor_bytes(state, &end, 135, 1);
    mlk_keccakf1600_permute(state);
    mlk_keccakf1600_extract_bytes(state, out, 0, 32);
    mlk_zeroize(state, 25 * sizeof(uint64_t));
}
#endif
