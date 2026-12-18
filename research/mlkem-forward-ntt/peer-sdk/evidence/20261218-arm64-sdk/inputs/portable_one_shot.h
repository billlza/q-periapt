/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Public matrix generation for single-use portable ML-KEM-768.
 * The stream, indices and rejection counts here depend on the public rho.
 */
#if !defined(QPN_MLKEM_BUILD_PORTABLE) || UINTPTR_MAX != UINT64_MAX
#error This path requires 64-bit portable C
#endif
#define QPN_MLKEM_PORTABLE_ONE_SHOT 1

static int qpn_portable_one_shot(uint8_t ct[1088], uint8_t ss[32],
                                 const uint8_t pk[1184], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t digest[32];
    int rc = qpn_public_expand(&matrix, &public_vector, digest, pk);
    if (rc != 0) return rc;
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, digest, m);
}
