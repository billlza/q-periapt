/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Decode and validate the public ML-KEM-768 vector once. Keep the native
 * matrix, noise sampling, NTT, compression and platform FIPS 202 profile.
 */
#if !defined(QPN_MLKEM_BUILD_NATIVE_AARCH64) || defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER)
#error Native AArch64 with standard coefficient order required
#endif
#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329
#error This implementation only supports ML-KEM-768
#endif
#include <arm_neon.h>
#define QPN_MLKEM_AARCH64_ONE_SHOT 1

static int qpn_aarch64_one_shot(uint8_t ct[1088], uint8_t ss[32],
                                const uint8_t pk[1184], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t rho[32], digest[32];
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
    mlk_memcpy(rho, pk + 1152, 32);
    mlk_gen_matrix(&matrix, rho, 1);
    mlk_hash_h(digest, pk, 1184);
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, digest, m);
}
