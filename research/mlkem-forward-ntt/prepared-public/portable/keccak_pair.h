/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * FIPS 202, Keccak-f[1600]. Transpose independent states into adjacent
 * uint64_t lanes so the C compiler can vectorize across messages.
 * Rotations and all array indices are public compile-time constants.
 */
#define MLK_USE_NATIVE_FIPS202_X4
#ifndef QPN_PORTABLE_X4_H
#define QPN_PORTABLE_X4_H
#include "src/fips202/native/api.h"
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len);

static int mlk_keccak_f1600_x4_native(uint64_t *state)
{
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    enum { W = 2 };
    unsigned base, j, i, round;
    typedef uint64_t lane __attribute__((vector_size(16)));
    struct {
        lane a[25], b[25], c[5], d[5];
    } x;
    for (base = 0; base < 4; base += W) {
        for (i = 0; i < 25; ++i)
            for (j = 0; j < W; ++j)
                x.a[i][j] = state[25 * (base + j) + i];
        for (round = 0; round < 24; ++round) {
#define QP_ROL(z, s) (((z) << (s)) | ((z) >> (64 - (s))))
            x.c[0] = x.a[0] ^ x.a[0+5] ^ x.a[0+10] ^ x.a[0+15] ^ x.a[0+20];
            x.c[1] = x.a[1] ^ x.a[1+5] ^ x.a[1+10] ^ x.a[1+15] ^ x.a[1+20];
            x.c[2] = x.a[2] ^ x.a[2+5] ^ x.a[2+10] ^ x.a[2+15] ^ x.a[2+20];
            x.c[3] = x.a[3] ^ x.a[3+5] ^ x.a[3+10] ^ x.a[3+15] ^ x.a[3+20];
            x.c[4] = x.a[4] ^ x.a[4+5] ^ x.a[4+10] ^ x.a[4+15] ^ x.a[4+20];
            x.d[0] = x.c[4] ^ QP_ROL(x.c[1], 1);
            x.d[1] = x.c[0] ^ QP_ROL(x.c[2], 1);
            x.d[2] = x.c[1] ^ QP_ROL(x.c[3], 1);
            x.d[3] = x.c[2] ^ QP_ROL(x.c[4], 1);
            x.d[4] = x.c[3] ^ QP_ROL(x.c[0], 1);
            x.b[0] = (x.a[0] ^ x.d[0]);
            x.b[10] = QP_ROL((x.a[1] ^ x.d[1]), 1);
            x.b[20] = QP_ROL((x.a[2] ^ x.d[2]), 62);
            x.b[5] = QP_ROL((x.a[3] ^ x.d[3]), 28);
            x.b[15] = QP_ROL((x.a[4] ^ x.d[4]), 27);
            x.b[16] = QP_ROL((x.a[5] ^ x.d[0]), 36);
            x.b[1] = QP_ROL((x.a[6] ^ x.d[1]), 44);
            x.b[11] = QP_ROL((x.a[7] ^ x.d[2]), 6);
            x.b[21] = QP_ROL((x.a[8] ^ x.d[3]), 55);
            x.b[6] = QP_ROL((x.a[9] ^ x.d[4]), 20);
            x.b[7] = QP_ROL((x.a[10] ^ x.d[0]), 3);
            x.b[17] = QP_ROL((x.a[11] ^ x.d[1]), 10);
            x.b[2] = QP_ROL((x.a[12] ^ x.d[2]), 43);
            x.b[12] = QP_ROL((x.a[13] ^ x.d[3]), 25);
            x.b[22] = QP_ROL((x.a[14] ^ x.d[4]), 39);
            x.b[23] = QP_ROL((x.a[15] ^ x.d[0]), 41);
            x.b[8] = QP_ROL((x.a[16] ^ x.d[1]), 45);
            x.b[18] = QP_ROL((x.a[17] ^ x.d[2]), 15);
            x.b[3] = QP_ROL((x.a[18] ^ x.d[3]), 21);
            x.b[13] = QP_ROL((x.a[19] ^ x.d[4]), 8);
            x.b[14] = QP_ROL((x.a[20] ^ x.d[0]), 18);
            x.b[24] = QP_ROL((x.a[21] ^ x.d[1]), 2);
            x.b[9] = QP_ROL((x.a[22] ^ x.d[2]), 61);
            x.b[19] = QP_ROL((x.a[23] ^ x.d[3]), 56);
            x.b[4] = QP_ROL((x.a[24] ^ x.d[4]), 14);
            x.a[0+0] = x.b[0+0] ^ ((~x.b[0+1]) & x.b[0+2]);
            x.a[0+1] = x.b[0+1] ^ ((~x.b[0+2]) & x.b[0+3]);
            x.a[0+2] = x.b[0+2] ^ ((~x.b[0+3]) & x.b[0+4]);
            x.a[0+3] = x.b[0+3] ^ ((~x.b[0+4]) & x.b[0+0]);
            x.a[0+4] = x.b[0+4] ^ ((~x.b[0+0]) & x.b[0+1]);
            x.a[5+0] = x.b[5+0] ^ ((~x.b[5+1]) & x.b[5+2]);
            x.a[5+1] = x.b[5+1] ^ ((~x.b[5+2]) & x.b[5+3]);
            x.a[5+2] = x.b[5+2] ^ ((~x.b[5+3]) & x.b[5+4]);
            x.a[5+3] = x.b[5+3] ^ ((~x.b[5+4]) & x.b[5+0]);
            x.a[5+4] = x.b[5+4] ^ ((~x.b[5+0]) & x.b[5+1]);
            x.a[10+0] = x.b[10+0] ^ ((~x.b[10+1]) & x.b[10+2]);
            x.a[10+1] = x.b[10+1] ^ ((~x.b[10+2]) & x.b[10+3]);
            x.a[10+2] = x.b[10+2] ^ ((~x.b[10+3]) & x.b[10+4]);
            x.a[10+3] = x.b[10+3] ^ ((~x.b[10+4]) & x.b[10+0]);
            x.a[10+4] = x.b[10+4] ^ ((~x.b[10+0]) & x.b[10+1]);
            x.a[15+0] = x.b[15+0] ^ ((~x.b[15+1]) & x.b[15+2]);
            x.a[15+1] = x.b[15+1] ^ ((~x.b[15+2]) & x.b[15+3]);
            x.a[15+2] = x.b[15+2] ^ ((~x.b[15+3]) & x.b[15+4]);
            x.a[15+3] = x.b[15+3] ^ ((~x.b[15+4]) & x.b[15+0]);
            x.a[15+4] = x.b[15+4] ^ ((~x.b[15+0]) & x.b[15+1]);
            x.a[20+0] = x.b[20+0] ^ ((~x.b[20+1]) & x.b[20+2]);
            x.a[20+1] = x.b[20+1] ^ ((~x.b[20+2]) & x.b[20+3]);
            x.a[20+2] = x.b[20+2] ^ ((~x.b[20+3]) & x.b[20+4]);
            x.a[20+3] = x.b[20+3] ^ ((~x.b[20+4]) & x.b[20+0]);
            x.a[20+4] = x.b[20+4] ^ ((~x.b[20+0]) & x.b[20+1]);
            x.a[0] ^= (lane){rc[round],rc[round]};
#undef QP_ROL
        }
        for (i = 0; i < 25; ++i)
            for (j = 0; j < W; ++j)
                state[25 * (base + j) + i] = x.a[i][j];
    }
    mlk_zeroize(&x, sizeof(x));
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
