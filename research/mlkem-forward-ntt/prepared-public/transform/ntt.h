/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Standard C, natural ML-KEM NTT order. No ISA-specific operations.
 * The control and the two candidate directions are independently selectable.
 */
#ifdef QP_FORWARD
#define MLK_USE_NATIVE_NTT
#endif
#define MLK_USE_NATIVE_INTT
#ifndef QP_C_TRANSFORMS_H
#define QP_C_TRANSFORMS_H
#include "src/native/api.h"

/* Centered 2^16 * 17^bitreverse7(i) modulo 3329. */
static const int16_t qp_root[128] = {
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105,
    422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119,
    -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384,
    -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478,
    -108, -308, 996, 991, 958, -1460, 1522, 1628,
};

/* For any int16_t x and |z| <= 1664, |a| <= 54525952 and
 * |a - 3329*t| <= 163610624. t is the centered low word of
 * a / 3329 modulo 65536. The difference is divisible by 65536.
 * Both shifts operate on unsigned values. Bias before narrowing. */
static inline int16_t qp_mont(int16_t x, int16_t z)
{
    const int32_t a = (int32_t)x * z;
    const int32_t t = (int32_t)(((uint32_t)a * 62209u + 32768u) & 65535u) - 32768;
    const uint32_t r = (uint32_t)(a - 3329 * t) + 2147483648u;
    return (int16_t)((int32_t)(r >> 16) - 32768);
}

/* For |x| <= 20000, y is in [14954,54954]. Since
 * 3329*20159 = 2^26+447, the surplus for y = 3329*m+r
 * is <= 16*447 + 3328*20159 < 2^26. */
static inline int16_t qp_center(int16_t x)
{
    const uint32_t y = (uint32_t)((int32_t)x + 34954);
    const int32_t m = (int32_t)((y * 20159u) >> 26) - 10;
    return (int16_t)((int32_t)x - 3329 * m);
}

static inline void qp_inverse_layer(int16_t p[256], unsigned len, unsigned reduce)
{
    unsigned k = 256u / len;
    for (unsigned base = 0; base < 256; base += 2 * len) {
        const int16_t z = qp_root[--k];
        for (unsigned j = base; j < base + len; ++j) {
            const int16_t a = p[j], b = p[j + len];
            const int16_t s = (int16_t)(a + b);
            p[j] = reduce ? qp_center(s) : s;
            p[j + len] = qp_mont((int16_t)(b - a), z);
        }
    }
}

static MLK_INLINE int mlk_intt_native(int16_t p[256])
{
    /* Initial scale accepts the full signed domain. A Montgomery
     * product by a centered root has magnitude < 2500. Three layers
     * double the sum bound up to 20000. At the third layer only
     * sums need centering, since products already have magnitude
     * below 2500. The final bound 5000 is below 8q. */
    for (unsigned i = 0; i < 256; ++i)
        p[i] = qp_mont(p[i], 1441);
    qp_inverse_layer(p, 2, 0);
    qp_inverse_layer(p, 4, 0);
    qp_inverse_layer(p, 8, 1);
    qp_inverse_layer(p, 16, 0);
    qp_inverse_layer(p, 32, 0);
    qp_inverse_layer(p, 64, 1);
    qp_inverse_layer(p, 128, 0);
    return MLK_NATIVE_FUNC_SUCCESS;
}

#ifdef QP_FORWARD
static inline void qp_forward_layer(int16_t p[256], unsigned len)
{
    unsigned k = 128u / len;
    for (unsigned base = 0; base < 256; base += 2 * len) {
        const int16_t z = qp_root[k++];
        for (unsigned j = base; j < base + len; ++j) {
            const int16_t a = p[j], t = qp_mont(p[j + len], z);
            p[j] = (int16_t)(a + t);
            p[j + len] = (int16_t)(a - t);
        }
    }
}
static MLK_INLINE int mlk_ntt_native(int16_t p[256])
{
    /* |input| < q. Each stage adds at most 2500 in magnitude,
     * so all intermediates are below q + 7*2500 < 8q. */
    qp_forward_layer(p, 128);
    qp_forward_layer(p, 64);
    qp_forward_layer(p, 32);
    qp_forward_layer(p, 16);
    qp_forward_layer(p, 8);
    qp_forward_layer(p, 4);
    qp_forward_layer(p, 2);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
#endif
