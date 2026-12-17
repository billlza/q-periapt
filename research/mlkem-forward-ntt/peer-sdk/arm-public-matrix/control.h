/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Public matrix generation for single-use portable ML-KEM-768.
 * The stream, indices and rejection counts here depend on the public rho.
 */
#if !defined(QPN_MLKEM_BUILD_PORTABLE) || UINTPTR_MAX != UINT64_MAX
#error This path requires 64-bit portable C
#endif
#define QPN_MLKEM_PORTABLE_ONE_SHOT 1

#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error This implementation only supports ML-KEM-768
#endif
#ifdef MLK_USE_NATIVE_NTT_CUSTOM_ORDER
#error This implementation requires the portable coefficient order
#endif

static unsigned qpn_collect_public(int16_t r[256], unsigned n, const uint8_t *s, unsigned bytes)
{
    /* Four triples can accept at most eight values. An invalid candidate
     * leaves its index unchanged for the next store. Only the prefix [0,n)
     * is consumed. The largest store index in a group is 248 + 7. */
    while (bytes >= 12 && n <= 248) {
        for (unsigned j = 0; j < 12; j += 3) {
            unsigned a = (unsigned)s[j] | (((unsigned)s[j+1] & 15u) << 8);
            unsigned b = ((unsigned)s[j+1] >> 4) | ((unsigned)s[j+2] << 4);
            r[n] = (int16_t)a;
            n += (unsigned)(a < 3329u);
            r[n] = (int16_t)b;
            n += (unsigned)(b < 3329u);
        }
        bytes -= 12;
        s += 12;
    }
    while (bytes >= 3 && n < 256) {
        unsigned a = (unsigned)s[0] | (((unsigned)s[1] & 15u) << 8);
        unsigned b = ((unsigned)s[1] >> 4) | ((unsigned)s[2] << 4);
        if (a < 3329u) r[n++] = (int16_t)a;
        if (n < 256 && b < 3329u) r[n++] = (int16_t)b;
        bytes -= 3;
        s += 3;
    }
    return n;
}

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

static int qpn_portable_one_shot(uint8_t ct[1088], uint8_t ss[32],
                                 const uint8_t pk[1184], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t rho[32], digest[32];
    /* The portable 12-bit decode yields values in [0,4095]. The sum
     * with 4096 - 3329 fits 13 bits. Its bit 12 detects x >= 3329.
     * Fold all coefficients before branching. The last 32 bytes are rho. */
    unsigned bad = 0;
    mlk_polyvec_frombytes(&public_vector, pk);
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 256; ++j) {
            bad |= (unsigned)public_vector.vec[i].coeffs[j] + 767u;
        }
    }
    if ((bad >> 12) != 0) return MLK_ERR_INVALID_PK;
    mlk_memcpy(rho, pk + 1152, 32);
    qpn_public_matrix(&matrix, rho);
    mlk_hash_h(digest, pk, 1184);
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, digest, m);
}
