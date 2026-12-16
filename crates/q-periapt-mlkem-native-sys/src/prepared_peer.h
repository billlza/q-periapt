/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private ML-KEM-768 extension for the mlkem-native 2.1.0 SCU.
 * Retain only public values. Copy into typed, correctly aligned objects
 * before arithmetic. Rust keeps the opaque bytes private and tier-bound.
 */
#include "src/fips202/keccakf1600.h"
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
#include "peer_pack.h"
#endif
typedef char qpn_matrix_size[(sizeof(mlk_polymat) == 4608) ? 1 : -1];
typedef char qpn_vector_size[(sizeof(mlk_polyvec) == 1536) ? 1 : -1];

QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_prepare_peer)(
    uint8_t out[6176], const uint8_t ek[1184]);
QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_apply_peer)(
    uint8_t ct[1088], uint8_t ss[32], const uint8_t in[6176], const uint8_t m[32]);

int QPN_MLKEM_BRIDGE(768_prepare_peer)(uint8_t out[6176], const uint8_t ek[1184])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    uint8_t rho[32];
    int rc = mlk_kem_check_pk(ek, NULL);
    if (rc != 0) return rc;
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&public_vector, rho, ek);
    mlk_gen_matrix(&matrix, rho, 1);
    mlk_memcpy(out, &matrix, sizeof(matrix));
    mlk_memcpy(out + 4608, &public_vector, sizeof(public_vector));
    mlk_hash_h(out + 6144, ek, 1184);
    return 0;
}

int QPN_MLKEM_BRIDGE(768_apply_peer)(uint8_t ct[1088], uint8_t ss[32],
                                    const uint8_t in[6176], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    mlk_memcpy(&matrix, in, sizeof(matrix));
    mlk_memcpy(&public_vector, in + 4608, sizeof(public_vector));
    struct {
        mlk_polyvec r, e1, u;
        mlk_poly v, e2, msg;
        mlk_polyvec_mulcache cache;
        uint8_t input[64], kr[64];
    } w;
    mlk_memcpy(w.input, m, 32);
    mlk_memcpy(w.input + 32, in + 6144, 32);
    mlk_hash_g(w.kr, w.input, 64);
    mlk_poly_frommsg(&w.msg, m);
    MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)(&w.r, &w.e1, &w.e2, w.kr + 32);
    mlk_polyvec_ntt(&w.r);
    mlk_polyvec_mulcache_compute(&w.cache, &w.r);
    MLK_ADD_PARAM_SET(mlk_matvec_mul)(&w.u, &matrix, &w.r, &w.cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&w.v, &public_vector, &w.r, &w.cache);
    mlk_polyvec_invntt_tomont(&w.u);
    mlk_poly_invntt_tomont(&w.v);
    mlk_polyvec_add(&w.u, &w.e1);
    mlk_poly_add(&w.v, &w.e2);
    mlk_poly_add(&w.v, &w.msg);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qpn_peer_emit_10(ct + i*320, w.u.vec[i].coeffs);
    qpn_peer_emit_4(ct + MLKEM_K*320, w.v.coeffs);
#else
    mlk_polyvec_reduce(&w.u);
    mlk_poly_reduce(&w.v);
    MLK_ADD_PARAM_SET(mlk_pack_ciphertext)(ct, &w.u, &w.v);
#endif
    mlk_memcpy(ss, w.kr, 32);
    mlk_zeroize(&w, sizeof(w));
    return 0;
}

/* Only the baseline build provides the common SHA3-256 entry points.
 * No AVX requirement may leak into the portable caller. */
#if !defined(QPN_MLKEM_BUILD_NATIVE_X86_64)
QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_absorb)(
    uint64_t state[25], unsigned pos, const uint8_t *data, size_t len);
QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_finish)(
    uint64_t state[25], unsigned pos, uint8_t out[32]);
void QPN_MLKEM_BRIDGE(peer_absorb)(uint64_t state[25], unsigned pos,
                                  const uint8_t *data, size_t len)
{
    while (len != 0) {
        unsigned take = len < 136u - pos ? (unsigned)len : 136u - pos;
        mlk_keccakf1600_xor_bytes(state, data, pos, take);
        pos += take;
        data += take;
        len -= take;
        if (pos == 136u) {
            mlk_keccakf1600_permute(state);
            pos = 0;
        }
    }
}
void QPN_MLKEM_BRIDGE(peer_finish)(uint64_t state[25], unsigned pos, uint8_t out[32])
{
    const uint8_t domain = 0x06, end = 0x80;
    mlk_keccakf1600_xor_bytes(state, &domain, pos, 1);
    mlk_keccakf1600_xor_bytes(state, &end, 135, 1);
    mlk_keccakf1600_permute(state);
    mlk_keccakf1600_extract_bytes(state, out, 0, 32);
    mlk_zeroize(state, 25 * sizeof(uint64_t));
}
#endif
