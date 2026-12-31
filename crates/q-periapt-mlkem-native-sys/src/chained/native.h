/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_CHAINED_NATIVE_H
#define QPN_CHAINED_NATIVE_H
#define MLK_ARITH_BACKEND_X86_64_DEFAULT
#define MLK_USE_NATIVE_REJ_UNIFORM
#define MLK_USE_NATIVE_POLY_REDUCE
#define MLK_USE_NATIVE_POLY_TOMONT
#define MLK_USE_NATIVE_POLY_COMPRESS_D4
#define MLK_USE_NATIVE_POLY_COMPRESS_D5
#define MLK_USE_NATIVE_POLY_COMPRESS_D10
#define MLK_USE_NATIVE_POLY_COMPRESS_D11
#define MLK_USE_NATIVE_POLY_DECOMPRESS_D4
#define MLK_USE_NATIVE_POLY_DECOMPRESS_D5
#define MLK_USE_NATIVE_POLY_DECOMPRESS_D10
#define MLK_USE_NATIVE_POLY_DECOMPRESS_D11
#include "codec.h"
#define MLK_USE_NATIVE_POLY_TOBYTES
#define MLK_USE_NATIVE_POLY_FROMBYTES
#include "arithmetic.h"
#define MLK_USE_NATIVE_NTT
#define MLK_USE_NATIVE_INTT
#define MLK_USE_NATIVE_POLY_MULCACHE_COMPUTE
#define MLK_USE_NATIVE_POLYVEC_BASEMUL_ACC_MONTGOMERY_CACHED
#include "native/api.h"

static MLK_INLINE int mlk_ntt_native(int16_t p[256])
{
    return qpn_030_forward_ntt(p);
}

static MLK_INLINE int mlk_intt_native(int16_t p[256])
{
    qpn_030_inverse(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_mulcache_compute_native(int16_t c[128], const int16_t p[256])
{
    qpn_030_cache(c, p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

#define QPN_DOT(K)                                                           \
    static MLK_INLINE int mlk_polyvec_basemul_acc_montgomery_cached_k##K##_native( \
        int16_t out[256], const int16_t a[K * 256], const int16_t b[K * 256], \
        const int16_t c[K * 128])                                             \
    {                                                                         \
        qpn_030_dot(out, a, b, c, K);                                             \
        return MLK_NATIVE_FUNC_SUCCESS;                                       \
    }
QPN_DOT(2)
QPN_DOT(3)
QPN_DOT(4)
#undef QPN_DOT

#include "native/x86_64/src/arith_native_x86_64.h"

static MLK_INLINE int mlk_poly_tobytes_native(uint8_t out[384], const int16_t a[256])
{
    qpn_030_encode12(out, a);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_frombytes_native(int16_t a[256], const uint8_t in[384])
{
    qpn_030_decode12(a, in);
    return MLK_NATIVE_FUNC_SUCCESS;
}

#include "sampler.h"

static MLK_INLINE int mlk_rej_uniform_native(int16_t *r, unsigned len,
                                             const uint8_t *buf, unsigned buflen)
{
    /* The variable-count sampler handles public matrix bytes only.
     * Retain the upstream C tail for partially filled polynomials. */
    if (len != MLKEM_N || buflen % 12 != 0) return MLK_NATIVE_FUNC_FALLBACK;
    return (int)qpn_030_sample_public(r, buf, buflen);
}

static MLK_INLINE int mlk_poly_reduce_native(int16_t p[256])
{
    mlk_reduce_avx2_asm(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_tomont_native(int16_t p[256])
{
    mlk_tomont_avx2_asm(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

#define QPN_CODEC(D)                                                          \
    static MLK_INLINE int mlk_poly_compress_d##D##_native(                     \
        uint8_t out[MLKEM_POLYCOMPRESSEDBYTES_D##D], const int16_t p[256])    \
    {                                                                         \
        mlk_poly_compress_d##D##_avx2_asm(out, p, mlk_compress_d##D##_data);  \
        return MLK_NATIVE_FUNC_SUCCESS;                                       \
    }                                                                         \
    static MLK_INLINE int mlk_poly_decompress_d##D##_native(                   \
        int16_t out[256], const uint8_t p[MLKEM_POLYCOMPRESSEDBYTES_D##D])    \
    {                                                                         \
        mlk_poly_decompress_d##D##_avx2_asm(out, p, mlk_decompress_d##D##_data); \
        return MLK_NATIVE_FUNC_SUCCESS;                                       \
    }
QPN_CODEC(4)
QPN_CODEC(5)
QPN_CODEC(10)
QPN_CODEC(11)
#undef QPN_CODEC
#endif
