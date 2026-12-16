/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Research only. Included once per level in a transient copy of the SCU.
 * Uses the mlkem-native 2.1.0 internal operations in indcpa.c and kem.c.
 * Nothing here accepts, serializes or imports a prepared object from callers.
 */
#define PK_CONTEXT MLK_ADD_PARAM_SET(qp_public_)
#define PREPARE MLK_ADD_PARAM_SET(qp_prepare_)
#define ENCAP MLK_ADD_PARAM_SET(qp_use_)
#define MEASURE MLK_ADD_PARAM_SET(qp_measure_)
#define RUN MLK_ADD_PARAM_SET(qp_run_)
#define EK_LEN MLKEM_INDCCA_PUBLICKEYBYTES
#define CT_LEN MLKEM_INDCCA_CIPHERTEXTBYTES

typedef struct {
    mlk_polymat transpose;
    mlk_polyvec public_vector;
    uint8_t hash[32];
    uint8_t ready;
} PK_CONTEXT;

static __attribute__((noinline)) int PREPARE(PK_CONTEXT *out, const uint8_t ek[EK_LEN])
{
    uint8_t rho[32];
    out->ready = 0;
    int rc = mlk_kem_check_pk(ek, NULL);
    if (rc != 0) {
        mlk_zeroize(out, sizeof(*out));
        return rc;
    }
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&out->public_vector, rho, ek);
    mlk_gen_matrix(&out->transpose, rho, 1);
    mlk_hash_h(out->hash, ek, EK_LEN);
    out->ready = 1;
    return 0;
}

/* Only public, deterministic functions of ek survive PREPARE. Every invocation
 * uses its own 32-byte m and regenerates the complete noise and message state. */
static __attribute__((noinline)) int ENCAP(uint8_t ct[CT_LEN], uint8_t ss[32],
                                          const PK_CONTEXT *key, const uint8_t m[32])
{
    if (!key->ready) {
        mlk_zeroize(ct, CT_LEN);
        mlk_zeroize(ss, 32);
        return MLK_ERR_INVALID_PK;
    }
    struct {
        mlk_polyvec r, e1, u;
        mlk_poly v, e2, msg;
        mlk_polyvec_mulcache cache;
        uint8_t input[64], kr[64];
    } w;
    mlk_memcpy(w.input, m, 32);
    mlk_memcpy(w.input + 32, key->hash, 32);
    mlk_hash_g(w.kr, w.input, 64);
    mlk_poly_frommsg(&w.msg, m);
    MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)(&w.r, &w.e1, &w.e2, w.kr + 32);
    mlk_polyvec_ntt(&w.r);
    mlk_polyvec_mulcache_compute(&w.cache, &w.r);
    MLK_ADD_PARAM_SET(mlk_matvec_mul)(&w.u, &key->transpose, &w.r, &w.cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&w.v, &key->public_vector, &w.r, &w.cache);
    mlk_polyvec_invntt_tomont(&w.u);
    mlk_poly_invntt_tomont(&w.v);
    mlk_polyvec_add(&w.u, &w.e1);
    mlk_poly_add(&w.v, &w.e2);
    mlk_poly_add(&w.v, &w.msg);
#if defined(QP_DIRECT_PACK)
#if MLKEM_K == 4
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qp_emit_11(ct + i*352, w.u.vec[i].coeffs);
    qp_emit_5(ct + MLKEM_K*352, w.v.coeffs);
#else
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qp_emit_10(ct + i*320, w.u.vec[i].coeffs);
    qp_emit_4(ct + MLKEM_K*320, w.v.coeffs);
#endif
#else
    mlk_polyvec_reduce(&w.u);
    mlk_poly_reduce(&w.v);
    MLK_ADD_PARAM_SET(mlk_pack_ciphertext)(ct, &w.u, &w.v);
#endif
    mlk_memcpy(ss, w.kr, 32);
    mlk_zeroize(&w, sizeof(w));
    return 0;
}
#include "measure.h"
#undef PK_CONTEXT
#undef PREPARE
#undef ENCAP
#undef MEASURE
#undef RUN
#undef EK_LEN
#undef CT_LEN
