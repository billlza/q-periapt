/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Included within the ML-KEM-768 single-compilation unit for tests only. */
#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
static int qpn_check_products(void)
{
    mlk_polymat matrix;
    mlk_polyvec pk, r, u;
    mlk_poly v, reference;
    mlk_polyvec_mulcache cache;
    uint32_t state = 203041;
    for (unsigned n = 0; n < 4096; ++n) {
        for (unsigned j = 0; j < 3; ++j) {
            for (unsigned i = 0; i < 256; ++i) {
                state = state * 1664525u + 1013904223u;
                int32_t value = (int32_t)(state >> 16) - 32768;
                if (n < 4)
                    value = (n < 2 ? n : (i + n) % 2) ? INT16_MIN : INT16_MAX;
                else if (n < 772)
                    value = (n - 4 == j * 256 + i) ? INT16_MIN : 0;
                r.vec[j].coeffs[i] = (int16_t)value;
                for (unsigned row = 0; row < 4; ++row) {
                    mlk_polyvec *a = row < 3 ? &matrix.vec[row] : &pk;
                    state = state * 1664525u + 1013904223u;
                    a->vec[j].coeffs[i] = (int16_t)(n < 4 ? 4095u : state >> 20);
                }
            }
        }
        qpn_peer_products(&u, &v, &matrix, &pk, &r);
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
        if (__builtin_cpu_supports("avx2")) {
            mlk_polyvec wu;
            mlk_poly wv;
            qpn_peer_products_wide(&wu, &wv, &matrix, &pk, &r);
            for (unsigned j = 0; j < 3; ++j)
                if (memcmp(wu.vec[j].coeffs, u.vec[j].coeffs, 512) != 0)
                    return 1;
            if (memcmp(wv.coeffs, v.coeffs, 512) != 0)
                return 1;
        }
#endif
        mlk_polyvec_mulcache_compute(&cache, &r);
        for (unsigned row = 0; row < 4; ++row) {
            const mlk_polyvec *a = row < 3 ? &matrix.vec[row] : &pk;
            const mlk_poly *out = row < 3 ? &u.vec[row] : &v;
            mlk_polyvec_basemul_acc_montgomery_cached(&reference, a, &r, &cache);
            for (unsigned i = 0; i < 256; ++i) {
                if (out->coeffs[i] != reference.coeffs[i] ||
                    out->coeffs[i] < -13949 || out->coeffs[i] > 13949)
                    return 1;
            }
        }
    }
    return 0;
}
#endif
