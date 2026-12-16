/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Experiment for public matrix generation in portable ML-KEM-768.
 * The stream, indices and rejection counts here depend on the public rho.
 */
#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error This experiment only supports ML-KEM-768
#endif
#ifdef MLK_USE_NATIVE_NTT_CUSTOM_ORDER
#error This experiment requires the portable coefficient order
#endif

static unsigned qp_collect(int16_t r[256], unsigned n, const uint8_t *s, unsigned bytes)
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

static void qp_public_matrix(mlk_polymat *out, const uint8_t rho[32])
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
        unsigned n = qp_collect(r, 0, stream, 3 * MLK_XOF_RATE);
        while (n < 256) {
            mlk_xof_squeezeblocks(stream, 1, &state);
            n = qp_collect(r, n, stream, MLK_XOF_RATE);
        }
        mlk_xof_release(&state);
    }
    mlk_zeroize(seed, sizeof(seed));
    mlk_zeroize(stream, sizeof(stream));
}

static int qp_check_matrix(void)
{
    mlk_polymat reference, candidate;
    uint8_t rho[32] = {0};
    for (unsigned i=0; i<2048; ++i) {
        rho[0]=(uint8_t)(i & 255u);
        rho[1]=(uint8_t)(i >> 8);
        mlk_gen_matrix(&reference, rho, 1);
        qp_public_matrix(&candidate, rho);
        if (memcmp(&reference, &candidate, sizeof(reference)) != 0) return 1;
    }
    return 0;
}
