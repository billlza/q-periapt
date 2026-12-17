/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private ML-KEM-768 extension for the mlkem-native 2.1.0 SCU.
 * Retain only public values. Copy into typed, correctly aligned objects
 * before arithmetic. Rust keeps the opaque bytes private and tier-bound.
 */
#include "src/fips202/keccakf1600.h"
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
#include "peer_pack.h"
#include "peer_inverse.h"

#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error This implementation only supports ML-KEM-768
#endif
#ifdef MLK_USE_NATIVE_NTT_CUSTOM_ORDER
#error This implementation requires the portable coefficient order
#endif

/* Public SHAKE128 matrix expansion for one-shot and prepared ML-KEM-768.
 * Eight consecutive candidates can write at most eight coefficients.
 * A rejected value is overwritten at the next store. Only the accepted
 * prefix is consumed. No secret or secret-dependent index enters here. */
static unsigned qpn_collect_public(int16_t r[256], unsigned n, const uint8_t *s, unsigned bytes)
{
    while (bytes >= 12u && n <= 248u) {
        /* Two overlapping, unaligned-safe loads span exactly 12 bytes.
         * The first load supplies bits 0..47, the second bits 48..95. */
#if defined(MLK_SYS_LITTLE_ENDIAN)
        uint64_t lo, hi;
        mlk_memcpy(&lo, s, 8);
        mlk_memcpy(&hi, s + 4, 8);
        const unsigned x0 = (unsigned)lo & 4095u;
        const unsigned x1 = (unsigned)(lo >> 12) & 4095u;
        const unsigned x2 = (unsigned)(lo >> 24) & 4095u;
        const unsigned x3 = (unsigned)(lo >> 36) & 4095u;
        const unsigned x4 = (unsigned)(hi >> 16) & 4095u;
        const unsigned x5 = (unsigned)(hi >> 28) & 4095u;
        const unsigned x6 = (unsigned)(hi >> 40) & 4095u;
        const unsigned x7 = (unsigned)(hi >> 52) & 4095u;
#else
        const unsigned x0 = (unsigned)((uint32_t)s[0] | ((uint32_t)s[1] << 8)) & 4095u;
        const unsigned x1 = ((unsigned)((uint32_t)s[1] | ((uint32_t)s[2] << 8)) >> 4);
        const unsigned x2 = (unsigned)((uint32_t)s[3] | ((uint32_t)s[4] << 8)) & 4095u;
        const unsigned x3 = ((unsigned)((uint32_t)s[4] | ((uint32_t)s[5] << 8)) >> 4);
        const unsigned x4 = (unsigned)((uint32_t)s[6] | ((uint32_t)s[7] << 8)) & 4095u;
        const unsigned x5 = ((unsigned)((uint32_t)s[7] | ((uint32_t)s[8] << 8)) >> 4);
        const unsigned x6 = (unsigned)((uint32_t)s[9] | ((uint32_t)s[10] << 8)) & 4095u;
        const unsigned x7 = ((unsigned)((uint32_t)s[10] | ((uint32_t)s[11] << 8)) >> 4);
#endif
        r[n] = (int16_t)x0;
        n += (unsigned)(x0 < 3329u);
        r[n] = (int16_t)x1;
        n += (unsigned)(x1 < 3329u);
        r[n] = (int16_t)x2;
        n += (unsigned)(x2 < 3329u);
        r[n] = (int16_t)x3;
        n += (unsigned)(x3 < 3329u);
        r[n] = (int16_t)x4;
        n += (unsigned)(x4 < 3329u);
        r[n] = (int16_t)x5;
        n += (unsigned)(x5 < 3329u);
        r[n] = (int16_t)x6;
        n += (unsigned)(x6 < 3329u);
        r[n] = (int16_t)x7;
        n += (unsigned)(x7 < 3329u);
        s += 12;
        bytes -= 12;
    }
    while (bytes >= 3 && n < 256) {
        unsigned a = (unsigned)s[0] | (((unsigned)s[1] & 15u) << 8);
        unsigned b = ((unsigned)s[1] >> 4) | ((unsigned)s[2] << 4);
        r[n] = (int16_t)a;
        n += (unsigned)(a < 3329u);
        if (n == 256) break;
        r[n] = (int16_t)b;
        n += (unsigned)(b < 3329u);
        bytes -= 3;
        s += 3;
    }
    return n;
}

#if defined(MLK_SYS_LITTLE_ENDIAN)
/* SHAKE128 on exactly rho || row || column. The SHAKE suffix 0x1f
 * follows byte 33 and the last rate bit is bit 63 of lane 20.
 * Rejection counts and additional squeezes depend only on public rho. */
static void qpn_public_matrix(mlk_polymat *out, const uint8_t rho[32])
{
    MLK_ALIGN uint64_t state[25];
    for (unsigned i = 0; i < 9; ++i) {
        int16_t *r = out->vec[i/3].vec[i%3].coeffs;
        mlk_memcpy(state, rho, 32);
        for (unsigned j = 5; j < 25; ++j) state[j] = 0;
        state[4] = 0x1f0000u | (i/3) | ((i%3) << 8);
        state[20] = UINT64_C(1) << 63;
        unsigned n = 0;
        do {
            mlk_keccakf1600_permute(state);
            n = qpn_collect_public(r, n, (const uint8_t *)state, MLK_XOF_RATE);
        } while (n < 256);
    }
    mlk_zeroize(state, sizeof(state));
}

#else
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

#endif

static int qpn_public_expand(mlk_polymat *matrix, mlk_polyvec *public_vector,
                             uint8_t digest[32], const uint8_t pk[1184])
{
    /* The portable 12-bit decode yields values in [0,4095]. The sum
     * with 4096 - 3329 fits 13 bits. Its bit 12 detects x >= 3329.
     * Fold all coefficients before branching. The last 32 bytes are rho. */
    unsigned bad = 0;
    mlk_polyvec_frombytes(public_vector, pk);
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 256; ++j) {
            bad |= (unsigned)public_vector->vec[i].coeffs[j] + 767u;
        }
    }
    if ((bad >> 12) != 0) return MLK_ERR_INVALID_PK;
    qpn_public_matrix(matrix, pk + 1152);
    mlk_hash_h(digest, pk, 1184);
    return 0;
}

/* The sampler starts at |x| <= 2. Each product has magnitude < 2500,
 * so even 7 successive additions stay below 17503. The stage and
 * twiddle order match the portable ML-KEM-768 transform. */
static inline void qpn_peer_forward_stage(int16_t p[256], unsigned len)
{
    for (unsigned i = 0; i < 128u / len; ++i) {
        const int16_t z = mlk_zetas[128u / len + i];
        for (unsigned k = 2 * i * len; k < (2 * i + 1) * len; ++k) {
            const int16_t a = p[k], b = qpn_peer_split(p[k + len], z);
            p[k] = (int16_t)(a + b);
            p[k + len] = (int16_t)(a - b);
        }
    }
}

static void qpn_peer_forward(mlk_polyvec *v)
{
    for (unsigned i = 0; i < 3; ++i) {
        int16_t *p = v->vec[i].coeffs;
        qpn_peer_forward_stage(p, 128);
        qpn_peer_forward_stage(p, 64);
        qpn_peer_forward_stage(p, 32);
        qpn_peer_forward_stage(p, 16);
        qpn_peer_forward_stage(p, 8);
        qpn_peer_forward_stage(p, 4);
        qpn_peer_forward_stage(p, 2);
    }
}

/* In ML-KEM-768 the two noise distributions coincide. The portable
 * four-way SHAKE computes a discarded fourth output for nonces 0..2.
 * Reuse one aligned scratch area and sample precisely nonces 0..6.
 * Leave the native four-way implementations on their original schedule. */
#if MLKEM_K != 3 || MLKEM_ETA1 != 2 || MLKEM_ETA2 != 2
#error The prepared sampler requires ML-KEM-768
#endif
static void qpn_peer_noise(mlk_polyvec *r, mlk_polyvec *e1, mlk_poly *e2,
                           const uint8_t seed[MLKEM_SYMBYTES])
{
    MLK_ALIGN uint8_t extkey[MLKEM_SYMBYTES + 1];
    MLK_ALIGN uint8_t buf[MLKEM_ETA1 * MLKEM_N / 4];
    mlk_poly *const out[7] = {&r->vec[0], &r->vec[1], &r->vec[2],
                              &e1->vec[0], &e1->vec[1], &e1->vec[2], e2};
    mlk_memcpy(extkey, seed, MLKEM_SYMBYTES);
    for (uint8_t i = 0; i < 7; ++i) {
        extkey[MLKEM_SYMBYTES] = i;
        mlk_prf_eta1(buf, extkey);
        MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[i], buf);
    }
    mlk_zeroize(buf, sizeof(buf));
    mlk_zeroize(extkey, sizeof(extkey));
}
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
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    uint8_t digest[32];
    int rc = qpn_public_expand(&matrix, &public_vector, digest, ek);
    if (rc != 0) return rc;
#else
    uint8_t rho[32];
    int rc = mlk_kem_check_pk(ek, NULL);
    if (rc != 0) return rc;
    MLK_ADD_PARAM_SET(mlk_unpack_pk)(&public_vector, rho, ek);
    mlk_gen_matrix(&matrix, rho, 1);
#endif
    mlk_memcpy(out, &matrix, sizeof(matrix));
    mlk_memcpy(out + 4608, &public_vector, sizeof(public_vector));
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    mlk_memcpy(out + 6144, digest, 32);
#else
    mlk_hash_h(out + 6144, ek, 1184);
#endif
    return 0;
}

/* Both callers supply aligned public objects and a validated key digest.
 * Only the prepared path crosses the opaque byte-storage boundary. */
static int qpn_peer_encrypt(uint8_t ct[1088], uint8_t ss[32],
                            const mlk_polymat *matrix, const mlk_polyvec *public_vector,
                            const uint8_t digest[32], const uint8_t m[32])
{
    struct {
        mlk_polyvec r, e1, u;
        mlk_poly v, e2, msg;
        mlk_polyvec_mulcache cache;
        uint8_t input[64], kr[64];
    } w;
    mlk_memcpy(w.input, m, 32);
    mlk_memcpy(w.input + 32, digest, 32);
    mlk_hash_g(w.kr, w.input, 64);
    mlk_poly_frommsg(&w.msg, m);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    qpn_peer_noise(&w.r, &w.e1, &w.e2, w.kr + 32);
    qpn_peer_forward(&w.r);
#else
    MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)(&w.r, &w.e1, &w.e2, w.kr + 32);
    mlk_polyvec_ntt(&w.r);
#endif
    mlk_polyvec_mulcache_compute(&w.cache, &w.r);
    MLK_ADD_PARAM_SET(mlk_matvec_mul)(&w.u, matrix, &w.r, &w.cache);
    mlk_polyvec_basemul_acc_montgomery_cached(&w.v, public_vector, &w.r, &w.cache);
#if defined(QPN_MLKEM_BUILD_PORTABLE) && UINTPTR_MAX == UINT64_MAX
    for (unsigned i = 0; i < MLKEM_K; ++i)
        qpn_peer_inverse(w.u.vec[i].coeffs);
    qpn_peer_inverse(w.v.coeffs);
#else
    mlk_polyvec_invntt_tomont(&w.u);
    mlk_poly_invntt_tomont(&w.v);
#endif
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

int QPN_MLKEM_BRIDGE(768_apply_peer)(uint8_t ct[1088], uint8_t ss[32],
                                    const uint8_t in[6176], const uint8_t m[32])
{
    mlk_polymat matrix;
    mlk_polyvec public_vector;
    mlk_memcpy(&matrix, in, sizeof(matrix));
    mlk_memcpy(&public_vector, in + 4608, sizeof(public_vector));
    return qpn_peer_encrypt(ct, ss, &matrix, &public_vector, in + 6144, m);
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
