/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_NATIVE_SIMD_H
#define QPN_NATIVE_SIMD_H
#include "arithmetic.h"
#define MLK_USE_NATIVE_NTT
#ifndef QPN_FORWARD_ONLY
#define MLK_USE_NATIVE_INTT
#define MLK_USE_NATIVE_POLY_MULCACHE_COMPUTE
#define MLK_USE_NATIVE_POLYVEC_BASEMUL_ACC_MONTGOMERY_CACHED
#endif
#ifdef QPN_NORMALIZE
#define MLK_USE_NATIVE_POLY_REDUCE
#define MLK_USE_NATIVE_POLY_TOMONT
#endif
#include "native/api.h"

#ifdef QPN_TEST_COUNT_NTT
static unsigned long counts[6];
unsigned long qpn_calls(unsigned index);
unsigned long qpn_calls(unsigned index) { return index < 6 ? counts[index] : 0; }
#define QPN_COUNT(i) (++counts[i])
#else
#define QPN_COUNT(i) ((void)0)
#endif

static MLK_INLINE int mlk_ntt_native(int16_t p[256])
{
    QPN_COUNT(0);
    return forward_ntt(p);
}

#ifndef QPN_FORWARD_ONLY
static MLK_INLINE int mlk_intt_native(int16_t p[256])
{
    QPN_COUNT(1);
    qpn_inverse(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_mulcache_compute_native(int16_t c[128], const int16_t p[256])
{
    QPN_COUNT(2);
    qpn_cache(c, p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

#define QPN_DOT(K)                                                           \
    static MLK_INLINE int mlk_polyvec_basemul_acc_montgomery_cached_k##K##_native( \
        int16_t out[256], const int16_t a[K * 256], const int16_t b[K * 256], \
        const int16_t c[K * 128])                                             \
    {                                                                         \
        QPN_COUNT(3);                                                         \
        qpn_dot(out, a, b, c, K);                                             \
        return MLK_NATIVE_FUNC_SUCCESS;                                       \
    }
QPN_DOT(2)
QPN_DOT(3)
QPN_DOT(4)
#undef QPN_DOT
#endif
#ifdef QPN_NORMALIZE
static MLK_INLINE int mlk_poly_reduce_native(int16_t p[256])
{
    QPN_COUNT(4);
    qpn_canonical(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}

static MLK_INLINE int mlk_poly_tomont_native(int16_t p[256])
{
    QPN_COUNT(5);
    qpn_tomont(p);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
#undef QPN_COUNT
#endif
