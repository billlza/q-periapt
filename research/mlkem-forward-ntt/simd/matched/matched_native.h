/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_MATCHED_NATIVE_H
#define QPN_MATCHED_NATIVE_H
/* Selected only after native admission in qualify.py. Reuse the pinned
 * x86 assembly for operations independent of the custom AVX2 NTT order.
 * The byte codec must use standard bit-reversed order with our transforms. */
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
#ifdef QPN_CODEC12
#include "codec.h"
#define MLK_USE_NATIVE_POLY_TOBYTES
#define MLK_USE_NATIVE_POLY_FROMBYTES
#endif
#include "native_simd.h"
#include "native/x86_64/src/arith_native_x86_64.h"

#ifdef QPN_CODEC12
static MLK_INLINE int mlk_poly_tobytes_native(uint8_t out[384], const int16_t a[256])
{
    qpn_encode12(out, a);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_frombytes_native(int16_t a[256], const uint8_t in[384])
{
    qpn_decode12(a, in);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif

#ifdef QPN_VBMI_SAMPLE
#include "public_sampler.h"
#endif

static MLK_INLINE int mlk_rej_uniform_native(int16_t *r, unsigned len,
                                             const uint8_t *buf, unsigned buflen)
{
    /* The vendor sampler accepts only complete blocks. Its C tail remains
     * identical to the baseline for partially filled public polynomials. */
    if (len != MLKEM_N || buflen % 12 != 0) return MLK_NATIVE_FUNC_FALLBACK;
#ifdef QPN_VBMI_SAMPLE
    return (int)qpn_sample_public(r, buf, buflen);
#else
    return (int)mlk_rej_uniform_avx2_asm(r, buf, buflen, mlk_rej_uniform_table);
#endif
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
