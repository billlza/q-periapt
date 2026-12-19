/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Decode and validate the public ML-KEM-768 vector once. Use native
 * rejection sampling, noise sampling, NTT, compression and FIPS 202.
 */
#if !defined(QPN_MLKEM_BUILD_NATIVE_AARCH64) || defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER)
#error Native AArch64 with standard coefficient order required
#endif
#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329
#error This implementation only supports ML-KEM-768
#endif
#include <arm_neon.h>
#define QPN_MLKEM_AARCH64_ONE_SHOT 1

#if defined(__linux__) && defined(MLK_USE_NATIVE_FIPS202_X4) && \
    !defined(MLK_USE_NATIVE_FIPS202_X4_EXTRACT_BYTES) && \
    !defined(MLK_USE_NATIVE_FIPS202_X4_XOR_BYTES)
#define QPN_ARM_PUBLIC_ROWS 1
/* The pinned Linux Armv8-A x4 backend uses four contiguous 25-word
 * states in little-endian order. Process three public SHAKE128 streams
 * alongside nine successive SHA3-256 blocks of the public key. Retain
 * the digest state between rows and use the existing native sampler. */
static void qpn_arm_public_rows(mlk_polymat *matrix, uint8_t digest[32],
                                const uint8_t pk[1184])
{
    MLK_ALIGN uint64_t states[4 * 25] = {0};
    MLK_ALIGN uint8_t stream[3][MLK_ALIGN_UP(3 * MLK_XOF_RATE)];
    uint64_t *hash = states + 75;
    for (unsigned row = 0; row < 3; ++row) {
        for (unsigned col = 0; col < 3; ++col) {
            uint64_t *lane = states + 25 * col;
            mlk_memcpy(lane, pk + 1152, 32);
            lane[4] = 0x1f0000u | row | (col << 8);
            for (unsigned i = 5; i < 25; ++i) lane[i] = 0;
            lane[20] = UINT64_C(1) << 63;
        }
        for (unsigned k = 0; k < 3; ++k) {
            const unsigned block = 3 * row + k;
            const unsigned words = block == 8 ? 12u : 17u;
            for (unsigned i = 0; i < words; ++i) {
                uint64_t word;
                mlk_memcpy(&word, pk + 136 * block + 8 * i, 8);
                hash[i] ^= word;
            }
            if (block == 8) {
                hash[12] ^= 0x06u;
                hash[16] ^= UINT64_C(1) << 63;
            }
            mlk_keccakf1600x4_permute(states);
            for (unsigned col = 0; col < 3; ++col)
                mlk_memcpy(stream[col] + k * MLK_XOF_RATE, states + 25 * col, MLK_XOF_RATE);
        }
        for (unsigned col = 0; col < 3; ++col) {
            int16_t *r = matrix->vec[row].vec[col].coeffs;
            unsigned n = mlk_rej_uniform(r, 256, 0, stream[col], 3 * MLK_XOF_RATE);
            /* Only a short public polynomial needs another squeeze.
             * The digest must never advance for such a tail. */
            if (n < 256) {
                MLK_ALIGN uint64_t tail[25];
                mlk_memcpy(tail, states + 25 * col, sizeof(tail));
                do {
                    mlk_keccakf1600_permute(tail);
                    n = mlk_rej_uniform(r, 256, n, (const uint8_t *)tail, MLK_XOF_RATE);
                } while (n < 256);
                mlk_zeroize(tail, sizeof(tail));
            }
        }
    }
    mlk_memcpy(digest, hash, 32);
    mlk_zeroize(states, sizeof(states));
    mlk_zeroize(stream, sizeof(stream));
}
#endif

static int qpn_aarch64_one_shot(uint8_t ct[1088], uint8_t ss[32],
                                const uint8_t pk[1184], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t digest[32];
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
            vst2q_s16(public_vector.vec[i].coeffs + j, pair);
            high = vmaxq_u16(high, vmaxq_u16(even, odd));
        }
    }
    if (vmaxvq_u16(high) >= 3329) return MLK_ERR_INVALID_PK;
#if defined(QPN_ARM_PUBLIC_ROWS)
    qpn_arm_public_rows(&matrix, digest, pk);
#else
    uint8_t rho[32];
    mlk_memcpy(rho, pk + 1152, 32);
    mlk_gen_matrix(&matrix, rho, 1);
    mlk_hash_h(digest, pk, 1184);
#endif
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, digest, m);
}
