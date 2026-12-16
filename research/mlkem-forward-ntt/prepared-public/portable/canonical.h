/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Exact canonical reduction for every signed 16-bit coefficient.
 * x = p + 10q lies in [522,66057]. For x = m*q+r, m <= 19,
 * 20159*q = 2^26+447. Hence 0 <= 447*m+20159*r < 2^26
 * even for r=q-1. All intermediates fit uint32_t.
 */
#define MLK_USE_NATIVE_POLY_REDUCE
#ifndef QPN_PORTABLE_REDUCE_H
#define QPN_PORTABLE_REDUCE_H
#include "src/native/api.h"
static MLK_INLINE int mlk_poly_reduce_native(int16_t p[256])
{
    unsigned i;
    for (i = 0; i < 256; i++) {
        const uint32_t x = (uint32_t)((int32_t)p[i] + 33290);
        const uint32_t m = (x * 20159u) >> 26;
        p[i] = (int16_t)(x - 3329u * m);
    }
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
