/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * FIPS 202, Keccak-f[1600]. Transpose independent states into adjacent
 * uint64_t lanes so the C compiler can vectorize across messages.
 * Each loop covers four independent messages. No compiler vector types.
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
    enum { W = 4 };
    unsigned base, j, i, round;
    typedef uint64_t lane[W];
    struct {
        lane a[25], b[25], c[5], d[5];
    } x;
    for (base = 0; base < 4; base += W) {
        for (i = 0; i < 25; ++i)
            for (j = 0; j < W; ++j)
                x.a[i][j] = state[25 * (base + j) + i];
        for (round = 0; round < 24; ++round) {
#define QP_ROL(z, s) (((z) << (s)) | ((z) >> (64 - (s))))
            for (j = 0; j < W; ++j)
                x.c[0][j] = x.a[0][j] ^ x.a[0+5][j] ^ x.a[0+10][j] ^ x.a[0+15][j] ^ x.a[0+20][j];
            for (j = 0; j < W; ++j)
                x.c[1][j] = x.a[1][j] ^ x.a[1+5][j] ^ x.a[1+10][j] ^ x.a[1+15][j] ^ x.a[1+20][j];
            for (j = 0; j < W; ++j)
                x.c[2][j] = x.a[2][j] ^ x.a[2+5][j] ^ x.a[2+10][j] ^ x.a[2+15][j] ^ x.a[2+20][j];
            for (j = 0; j < W; ++j)
                x.c[3][j] = x.a[3][j] ^ x.a[3+5][j] ^ x.a[3+10][j] ^ x.a[3+15][j] ^ x.a[3+20][j];
            for (j = 0; j < W; ++j)
                x.c[4][j] = x.a[4][j] ^ x.a[4+5][j] ^ x.a[4+10][j] ^ x.a[4+15][j] ^ x.a[4+20][j];
            for (j = 0; j < W; ++j)
                x.d[0][j] = x.c[4][j] ^ QP_ROL(x.c[1][j], 1);
            for (j = 0; j < W; ++j)
                x.d[1][j] = x.c[0][j] ^ QP_ROL(x.c[2][j], 1);
            for (j = 0; j < W; ++j)
                x.d[2][j] = x.c[1][j] ^ QP_ROL(x.c[3][j], 1);
            for (j = 0; j < W; ++j)
                x.d[3][j] = x.c[2][j] ^ QP_ROL(x.c[4][j], 1);
            for (j = 0; j < W; ++j)
                x.d[4][j] = x.c[3][j] ^ QP_ROL(x.c[0][j], 1);
            for (j = 0; j < W; ++j)
                x.b[0][j] = (x.a[0][j] ^ x.d[0][j]);
            for (j = 0; j < W; ++j)
                x.b[10][j] = QP_ROL((x.a[1][j] ^ x.d[1][j]), 1);
            for (j = 0; j < W; ++j)
                x.b[20][j] = QP_ROL((x.a[2][j] ^ x.d[2][j]), 62);
            for (j = 0; j < W; ++j)
                x.b[5][j] = QP_ROL((x.a[3][j] ^ x.d[3][j]), 28);
            for (j = 0; j < W; ++j)
                x.b[15][j] = QP_ROL((x.a[4][j] ^ x.d[4][j]), 27);
            for (j = 0; j < W; ++j)
                x.b[16][j] = QP_ROL((x.a[5][j] ^ x.d[0][j]), 36);
            for (j = 0; j < W; ++j)
                x.b[1][j] = QP_ROL((x.a[6][j] ^ x.d[1][j]), 44);
            for (j = 0; j < W; ++j)
                x.b[11][j] = QP_ROL((x.a[7][j] ^ x.d[2][j]), 6);
            for (j = 0; j < W; ++j)
                x.b[21][j] = QP_ROL((x.a[8][j] ^ x.d[3][j]), 55);
            for (j = 0; j < W; ++j)
                x.b[6][j] = QP_ROL((x.a[9][j] ^ x.d[4][j]), 20);
            for (j = 0; j < W; ++j)
                x.b[7][j] = QP_ROL((x.a[10][j] ^ x.d[0][j]), 3);
            for (j = 0; j < W; ++j)
                x.b[17][j] = QP_ROL((x.a[11][j] ^ x.d[1][j]), 10);
            for (j = 0; j < W; ++j)
                x.b[2][j] = QP_ROL((x.a[12][j] ^ x.d[2][j]), 43);
            for (j = 0; j < W; ++j)
                x.b[12][j] = QP_ROL((x.a[13][j] ^ x.d[3][j]), 25);
            for (j = 0; j < W; ++j)
                x.b[22][j] = QP_ROL((x.a[14][j] ^ x.d[4][j]), 39);
            for (j = 0; j < W; ++j)
                x.b[23][j] = QP_ROL((x.a[15][j] ^ x.d[0][j]), 41);
            for (j = 0; j < W; ++j)
                x.b[8][j] = QP_ROL((x.a[16][j] ^ x.d[1][j]), 45);
            for (j = 0; j < W; ++j)
                x.b[18][j] = QP_ROL((x.a[17][j] ^ x.d[2][j]), 15);
            for (j = 0; j < W; ++j)
                x.b[3][j] = QP_ROL((x.a[18][j] ^ x.d[3][j]), 21);
            for (j = 0; j < W; ++j)
                x.b[13][j] = QP_ROL((x.a[19][j] ^ x.d[4][j]), 8);
            for (j = 0; j < W; ++j)
                x.b[14][j] = QP_ROL((x.a[20][j] ^ x.d[0][j]), 18);
            for (j = 0; j < W; ++j)
                x.b[24][j] = QP_ROL((x.a[21][j] ^ x.d[1][j]), 2);
            for (j = 0; j < W; ++j)
                x.b[9][j] = QP_ROL((x.a[22][j] ^ x.d[2][j]), 61);
            for (j = 0; j < W; ++j)
                x.b[19][j] = QP_ROL((x.a[23][j] ^ x.d[3][j]), 56);
            for (j = 0; j < W; ++j)
                x.b[4][j] = QP_ROL((x.a[24][j] ^ x.d[4][j]), 14);
            for (j = 0; j < W; ++j)
                x.a[0+0][j] = x.b[0+0][j] ^ ((~x.b[0+1][j]) & x.b[0+2][j]);
            for (j = 0; j < W; ++j)
                x.a[0+1][j] = x.b[0+1][j] ^ ((~x.b[0+2][j]) & x.b[0+3][j]);
            for (j = 0; j < W; ++j)
                x.a[0+2][j] = x.b[0+2][j] ^ ((~x.b[0+3][j]) & x.b[0+4][j]);
            for (j = 0; j < W; ++j)
                x.a[0+3][j] = x.b[0+3][j] ^ ((~x.b[0+4][j]) & x.b[0+0][j]);
            for (j = 0; j < W; ++j)
                x.a[0+4][j] = x.b[0+4][j] ^ ((~x.b[0+0][j]) & x.b[0+1][j]);
            for (j = 0; j < W; ++j)
                x.a[5+0][j] = x.b[5+0][j] ^ ((~x.b[5+1][j]) & x.b[5+2][j]);
            for (j = 0; j < W; ++j)
                x.a[5+1][j] = x.b[5+1][j] ^ ((~x.b[5+2][j]) & x.b[5+3][j]);
            for (j = 0; j < W; ++j)
                x.a[5+2][j] = x.b[5+2][j] ^ ((~x.b[5+3][j]) & x.b[5+4][j]);
            for (j = 0; j < W; ++j)
                x.a[5+3][j] = x.b[5+3][j] ^ ((~x.b[5+4][j]) & x.b[5+0][j]);
            for (j = 0; j < W; ++j)
                x.a[5+4][j] = x.b[5+4][j] ^ ((~x.b[5+0][j]) & x.b[5+1][j]);
            for (j = 0; j < W; ++j)
                x.a[10+0][j] = x.b[10+0][j] ^ ((~x.b[10+1][j]) & x.b[10+2][j]);
            for (j = 0; j < W; ++j)
                x.a[10+1][j] = x.b[10+1][j] ^ ((~x.b[10+2][j]) & x.b[10+3][j]);
            for (j = 0; j < W; ++j)
                x.a[10+2][j] = x.b[10+2][j] ^ ((~x.b[10+3][j]) & x.b[10+4][j]);
            for (j = 0; j < W; ++j)
                x.a[10+3][j] = x.b[10+3][j] ^ ((~x.b[10+4][j]) & x.b[10+0][j]);
            for (j = 0; j < W; ++j)
                x.a[10+4][j] = x.b[10+4][j] ^ ((~x.b[10+0][j]) & x.b[10+1][j]);
            for (j = 0; j < W; ++j)
                x.a[15+0][j] = x.b[15+0][j] ^ ((~x.b[15+1][j]) & x.b[15+2][j]);
            for (j = 0; j < W; ++j)
                x.a[15+1][j] = x.b[15+1][j] ^ ((~x.b[15+2][j]) & x.b[15+3][j]);
            for (j = 0; j < W; ++j)
                x.a[15+2][j] = x.b[15+2][j] ^ ((~x.b[15+3][j]) & x.b[15+4][j]);
            for (j = 0; j < W; ++j)
                x.a[15+3][j] = x.b[15+3][j] ^ ((~x.b[15+4][j]) & x.b[15+0][j]);
            for (j = 0; j < W; ++j)
                x.a[15+4][j] = x.b[15+4][j] ^ ((~x.b[15+0][j]) & x.b[15+1][j]);
            for (j = 0; j < W; ++j)
                x.a[20+0][j] = x.b[20+0][j] ^ ((~x.b[20+1][j]) & x.b[20+2][j]);
            for (j = 0; j < W; ++j)
                x.a[20+1][j] = x.b[20+1][j] ^ ((~x.b[20+2][j]) & x.b[20+3][j]);
            for (j = 0; j < W; ++j)
                x.a[20+2][j] = x.b[20+2][j] ^ ((~x.b[20+3][j]) & x.b[20+4][j]);
            for (j = 0; j < W; ++j)
                x.a[20+3][j] = x.b[20+3][j] ^ ((~x.b[20+4][j]) & x.b[20+0][j]);
            for (j = 0; j < W; ++j)
                x.a[20+4][j] = x.b[20+4][j] ^ ((~x.b[20+0][j]) & x.b[20+1][j]);
            for (j = 0; j < W; ++j)
                x.a[0][j] ^= rc[round];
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
