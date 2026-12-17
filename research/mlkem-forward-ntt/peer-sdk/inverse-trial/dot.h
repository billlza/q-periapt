/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Private inverse NTT for the prepared 64-bit portable ML-KEM-768 path.
 * The last layer returns centered or unreduced representatives below
 * 5000 in magnitude. Adding noise (<= 2) and a message (<= 1665)
 * still fits int16_t. The direct encoder accepts all signed inputs.
 */
#ifndef QPN_PEER_INVERSE_H
#define QPN_PEER_INVERSE_H
#include <stdint.h>

/* Centered 2^16 * 17^bitreverse7(i) modulo 3329.
 * The first layer (indices 64..127) includes a factor of 512. */
static const int16_t qpn_peer_root[128] = {
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    1194, 446, 1195, -1154, -1344, -134, 1298, 496,
    -321, 934, 741, -476, 813, 839, 270, 770,
    550, -1144, 846, 1303, 1656, 284, 1373, 340,
    1525, 157, -378, -1078, 960, -1331, 24, 1548,
    -1150, -937, -861, -606, 1077, 1222, -1055, 197,
    443, 277, 1093, -1075, -1402, -546, 1463, -513,
    -842, -1045, 1477, 390, -792, -1149, 646, -1610,
    1297, -1233, 615, 1384, 1133, 1505, 278, 1286,
};

/* For |x| <= 65536 and |z| <= 1664, |a| <= 109051904.
 * t is the centered low word of a / 3329 modulo 65536.
 * |a - 3329*t| <= 218136576. The integral quotient by 65536
 * has magnitude <= 3328, or < 2500 for signed 16-bit x.
 * Both shifts operate on unsigned values. Bias before narrowing. */
static inline int16_t qpn_peer_mont(int32_t x, int16_t z)
{
    const int32_t a = x * z;
    const int32_t t = (int32_t)(((uint32_t)a * 62209u + 32768u) & 65535u) - 32768;
    const uint32_t r = (uint32_t)(a - 3329 * t) + 2147483648u;
    return (int16_t)((int32_t)(r >> 16) - 32768);
}

/* For |x| <= 20000, y is in [14954,54954]. Since
 * 3329*20159 = 2^26+447, the surplus for y = 3329*m+r
 * is <= 16*447 + 3328*20159 < 2^26. */
static inline int16_t qpn_peer_center(int16_t x)
{
    const uint32_t y = (uint32_t)((int32_t)x + 34954);
    const int32_t m = (int32_t)((y * 20159u) >> 26) - 10;
    return (int16_t)((int32_t)x - 3329 * m);
}

/* The low word of x * z * 62209 depends only on each low word.
 * Split off z * 62209 so the low product and x * z are independent.
 * For signed 16-bit x, |x*z| <= 54525952 and |t*q| <= 109084672.
 * The low words cancel. Toggle the sign bit of the unsigned difference
 * to obtain the biased high word and remove the bias before narrowing. */
static inline int16_t qpn_peer_split(int16_t x, int16_t z)
{
    const uint32_t a = (uint32_t)((int32_t)x * z);
    const uint16_t w = (uint16_t)((uint32_t)(uint16_t)z * 62209u);
    const uint16_t m = (uint16_t)((uint32_t)(uint16_t)x * w + 32768u);
    const int16_t t = (int16_t)((int32_t)m - 32768);
    const uint32_t b = (uint32_t)((int32_t)t * 3329);
    return (int16_t)((int32_t)(((a - b) ^ 0x80000000u) >> 16) - 32768);
}

static inline void qpn_peer_inverse_layer(int16_t p[256], unsigned len, unsigned reduce)
{
    unsigned k = 256u / len;
    for (unsigned base = 0; base < 256; base += 2 * len) {
        const int16_t z = qpn_peer_root[--k];
        for (unsigned j = base; j < base + len; ++j) {
            const int16_t a = p[j], b = p[j + len];
            const int16_t s = (int16_t)(a + b);
            p[j] = reduce ? qpn_peer_center(s) : s;
            p[j + len] = qpn_peer_split((int16_t)(b - a), z);
        }
    }
}

static inline void qpn_peer_inverse(int16_t p[256])
{
    /* Six products with |a|<=4095, |b|<=32768 and one signed
     * Montgomery reduction give |p| <= (6*4095+3329)/2 = 13949.5.
     * Each first-layer sum and difference fits a signed halfword.
     * Only the portable K=3 dot product is admitted here. */
    /* Scale each first-layer sum by 512 (1441 in Montgomery form)
     * and each difference by 512 times its root. Widen before adding.
     * Both legs are bounded by 3328. At layer three the sum is at
     * most 4*3328, within the centering domain. After centering,
     * all magnitudes are < 2500. Three more layers stay below
     * 20000, then the final layer stays below 5000. */
    for (unsigned i = 0; i < 64; ++i) {
        const int16_t z = qpn_peer_root[127 - i];
        for (unsigned j = 4*i; j < 4*i + 2; ++j) {
            const int32_t a = p[j], b = p[j + 2];
            p[j] = qpn_peer_split((int16_t)(a + b), 1441);
            p[j + 2] = qpn_peer_split((int16_t)(b - a), z);
        }
    }
    qpn_peer_inverse_layer(p, 4, 0);
    qpn_peer_inverse_layer(p, 8, 1);
    qpn_peer_inverse_layer(p, 16, 0);
    qpn_peer_inverse_layer(p, 32, 0);
    qpn_peer_inverse_layer(p, 64, 1);
    qpn_peer_inverse_layer(p, 128, 0);
}

static inline void qpn_peer_inverse_full(int16_t p[256])
{
    /* Scale each first-layer sum by 512 (1441 in Montgomery form)
     * and each difference by 512 times its root. Widen before adding.
     * Both legs are bounded by 3328. At layer three the sum is at
     * most 4*3328, within the centering domain. After centering,
     * all magnitudes are < 2500. Three more layers stay below
     * 20000, then the final layer stays below 5000. */
    for (unsigned i = 0; i < 64; ++i) {
        const int16_t z = qpn_peer_root[127 - i];
        for (unsigned j = 4*i; j < 4*i + 2; ++j) {
            const int32_t a = p[j], b = p[j + 2];
            p[j] = qpn_peer_mont(a + b, 1441);
            p[j + 2] = qpn_peer_mont(b - a, z);
        }
    }
    qpn_peer_inverse_layer(p, 4, 0);
    qpn_peer_inverse_layer(p, 8, 1);
    qpn_peer_inverse_layer(p, 16, 0);
    qpn_peer_inverse_layer(p, 32, 0);
    qpn_peer_inverse_layer(p, 64, 1);
    qpn_peer_inverse_layer(p, 128, 0);
}

#endif

