/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Scalar C99, ML-KEM-768 sampled r only. Same signed Montgomery
 * representatives as mlk_fqmul, including the -32768 low word.
 * With t = low16(x * low16(62209*z)), x*z and t*q have identical
 * low words. Subtract the upper halves separately. The subtraction
 * needs no borrow. All narrowing to signed types stays in range.
 */
static inline int16_t qpt_hi(int16_t x, int16_t y)
{
    const uint32_t a = (uint32_t)((int32_t)x * y);
    return (int16_t)((int32_t)((a ^ UINT32_C(0x80000000)) >> 16) - 32768);
}

static inline int16_t qpt_mul(int16_t x, int16_t z)
{
    const uint16_t factor = (uint16_t)((uint32_t)(int32_t)z * 62209u);
    const uint16_t low = (uint16_t)((uint32_t)(uint16_t)x * factor);
    const int16_t t = (int16_t)((int32_t)(low ^ 32768u) - 32768);
    return (int16_t)(qpt_hi(x, z) - qpt_hi(t, 3329));
}

static inline void qpt_stage(int16_t p[256], unsigned len)
{
    unsigned k = 128u / len;
    for (unsigned base = 0; base < 256; base += 2*len) {
        const int16_t z = mlk_zetas[k++];
        for (unsigned j = base; j < base+len; ++j) {
            const int16_t a = p[j];
            const int16_t b = qpt_mul(p[j+len], z);
            p[j] = (int16_t)(a + b);
            p[j+len] = (int16_t)(a - b);
        }
    }
}

/* |x| <= 32768, |z| <= 1664 gives |qpt_mul| <= 2496.5.
 * After 7 layers from noise in [-2,2], |r| <= 17474.
 * Even the test envelope [-3328,3328] stays below 20801.
 */
static void qpt_forward(mlk_polyvec *r, mlk_polyvec_mulcache *cache)
{
    for (unsigned i = 0; i < 3; ++i) {
        int16_t *p = r->vec[i].coeffs;
        int16_t *c = cache->vec[i].coeffs;
        qpt_stage(p, 128);
        qpt_stage(p, 64);
        qpt_stage(p, 32);
        qpt_stage(p, 16);
        qpt_stage(p, 8);
        qpt_stage(p, 4);
        for (unsigned j = 0; j < 64; ++j) {
            const int16_t z = mlk_zetas[64+j];
            const int16_t a = p[4*j], b = p[4*j+1];
            const int16_t x = qpt_mul(p[4*j+2], z);
            const int16_t y = qpt_mul(p[4*j+3], z);
            p[4*j] = (int16_t)(a+x);
            p[4*j+1] = (int16_t)(b+y);
            p[4*j+2] = (int16_t)(a-x);
            p[4*j+3] = (int16_t)(b-y);
            c[2*j] = qpt_mul(p[4*j+1], z);
            c[2*j+1] = qpt_mul(p[4*j+3], (int16_t)-z);
        }
    }
}

static inline void qpt_inv_layer(int16_t p[256], unsigned len, unsigned reduce)
{
    unsigned k = 256u / len;
    for (unsigned base = 0; base < 256; base += 2*len) {
        const int16_t z = qpn_peer_root[--k];
        for (unsigned j = base; j < base+len; ++j) {
            const int16_t a = p[j], b = p[j+len];
            const int16_t s = (int16_t)(a + b);
            p[j] = reduce ? qpn_peer_center(s) : s;
            p[j+len] = qpt_mul((int16_t)(b - a), z);
        }
    }
}
static void qpt_inverse(int16_t p[256])
{
    /* Preserve the wide first layer on arbitrary signed inputs. */
    for (unsigned i = 0; i < 64; ++i) {
        const int16_t z = qpn_peer_root[127-i];
        for (unsigned j = 4*i; j < 4*i+2; ++j) {
            const int32_t a = p[j], b = p[j+2];
            p[j] = qpn_peer_mont(a+b, 1441);
            p[j+2] = qpn_peer_mont(b-a, z);
        }
    }
    qpt_inv_layer(p, 4, 0);
    qpt_inv_layer(p, 8, 1);
    qpt_inv_layer(p, 16, 0);
    qpt_inv_layer(p, 32, 0);
    qpt_inv_layer(p, 64, 1);
    qpt_inv_layer(p, 128, 0);
}
