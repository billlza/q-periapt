/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Research fixture only. The pinned AVX2 Keccak x4 ABI takes four
 * sequential 25-word states. Keep this representation out of other tiers.
 */
#include "src/fips202/keccakf1600.h"
#if !defined(QPN_MLKEM_BUILD_NATIVE_X86_64) || defined(QPN_MLKEM_BUILD_CHAINED) || \
    !defined(MLK_FIPS202_X86_64_NEED_X4_AVX2) || !defined(MLK_SYS_LITTLE_ENDIAN) || \
    !defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER) || MLKEM_K != 3 || MLKEM_N != 256 || \
    MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error Requires the pinned Linux x86-64 AVX2 ML-KEM-768 unit
#endif

static void qp_row_expand(mlk_polymat *matrix, uint8_t hash[32], const uint8_t key[1184])
{
    MLK_ALIGN uint64_t states[100] = {0};
    MLK_ALIGN uint8_t output[3][MLK_ALIGN_UP(3 * MLK_XOF_RATE)];
    for (unsigned row = 0; row < 3; ++row) {
        /* Three new SHAKE128 streams. The SHA3-256 state survives row changes. */
        for (unsigned col = 0; col < 3; ++col) {
            uint64_t *s = states + 25 * col;
            mlk_memcpy(s, key + 1152, 32);
            s[4] = 0x1f0000u | row | (col << 8);
            for (unsigned j = 5; j < 25; ++j) s[j] = 0;
            s[20] = UINT64_C(1) << 63;
        }
        for (unsigned block = 0; block < 3; ++block) {
            unsigned index = 3 * row + block;
            unsigned words = index == 8 ? 12u : 17u;
            for (unsigned j = 0; j < words; ++j) {
                uint64_t x;
                mlk_memcpy(&x, key + index * 136 + j * 8, 8);
                states[75 + j] ^= x;
            }
            if (index == 8) {
                states[75 + 12] ^= 0x06u;
                states[75 + 16] ^= UINT64_C(1) << 63;
            }
            mlk_keccakf1600x4_permute(states);
            for (unsigned col = 0; col < 3; ++col)
                mlk_memcpy(output[col] + block * MLK_XOF_RATE, states + 25 * col, MLK_XOF_RATE);
        }
        for (unsigned col = 0; col < 3; ++col) {
            int16_t *r = matrix->vec[row].vec[col].coeffs;
            unsigned have = mlk_rej_uniform(r, 256, 0, output[col], 3 * MLK_XOF_RATE);
            /* Continue only the unfinished public polynomial. */
            while (have < 256) {
                uint64_t *s = states + 25 * col;
                mlk_keccakf1600_permute(s);
                have = mlk_rej_uniform(r, 256, have, (const uint8_t *)s, MLK_XOF_RATE);
            }
            mlk_poly_permute_bitrev_to_custom(r);
        }
    }
    mlk_memcpy(hash, states + 75, 32);
    mlk_zeroize(output, sizeof(output));
    mlk_zeroize(states, sizeof(states));
}

static int qp_row_enc(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184],
                      const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec v;
    uint8_t digest[32];
    int rc = mlk_kem_check_pk(pk, NULL);
    if (rc != 0) return rc;
    mlk_polyvec_frombytes(&v, pk);
    qp_row_expand(&matrix, digest, pk);
    return qpn_peer_encrypt(ct, ss, &matrix, &v, digest, m);
}
