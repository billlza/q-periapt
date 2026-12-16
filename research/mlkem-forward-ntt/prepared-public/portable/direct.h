/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Fold canonicalization into ciphertext compression. Each input is any
 * signed 16-bit coefficient. Unsigned wrap adds multiples of 2^d after
 * shifting, discarded by the final mask. See exhaustive.c.
 */
#ifndef QP_DIRECT_PACK_H
#define QP_DIRECT_PACK_H
#include <stdint.h>

static inline uint32_t qp_digit_4(int16_t x)
{
    const uint32_t scaled = (uint32_t)(int32_t)x * 161271u;
    return (uint32_t)(((scaled + 16777216u) >> 25) & 15u);
}

static inline void qp_emit_4(uint8_t out[128], const int16_t p[256])
{
    for (unsigned i = 0; i < 128; ++i) {
        const uint32_t a0 = qp_digit_4(p[2*i+0]);
        const uint32_t a1 = qp_digit_4(p[2*i+1]);
        out[1*i+0] = (uint8_t)(a0 | (a1 << 4));
    }
}

static inline uint32_t qp_digit_5(int16_t x)
{
    const uint32_t scaled = (uint32_t)(int32_t)x * 161271u;
    return (uint32_t)(((scaled + 8388608u) >> 24) & 31u);
}

static inline void qp_emit_5(uint8_t out[160], const int16_t p[256])
{
    for (unsigned i = 0; i < 32; ++i) {
        const uint32_t a0 = qp_digit_5(p[8*i+0]);
        const uint32_t a1 = qp_digit_5(p[8*i+1]);
        const uint32_t a2 = qp_digit_5(p[8*i+2]);
        const uint32_t a3 = qp_digit_5(p[8*i+3]);
        const uint32_t a4 = qp_digit_5(p[8*i+4]);
        const uint32_t a5 = qp_digit_5(p[8*i+5]);
        const uint32_t a6 = qp_digit_5(p[8*i+6]);
        const uint32_t a7 = qp_digit_5(p[8*i+7]);
        out[5*i+0] = (uint8_t)(a0 | (a1 << 5));
        out[5*i+1] = (uint8_t)((a1 >> 3) | (a2 << 2) | (a3 << 7));
        out[5*i+2] = (uint8_t)((a3 >> 1) | (a4 << 4));
        out[5*i+3] = (uint8_t)((a4 >> 4) | (a5 << 1) | (a6 << 6));
        out[5*i+4] = (uint8_t)((a6 >> 2) | (a7 << 3));
    }
}

static inline uint32_t qp_digit_10(int16_t x)
{
    const uint64_t scaled = (uint64_t)(int64_t)x * 41285357u;
    return (uint32_t)(((scaled + 67108864u) >> 27) & 1023u);
}

static inline void qp_emit_10(uint8_t out[320], const int16_t p[256])
{
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t a0 = qp_digit_10(p[4*i+0]);
        const uint32_t a1 = qp_digit_10(p[4*i+1]);
        const uint32_t a2 = qp_digit_10(p[4*i+2]);
        const uint32_t a3 = qp_digit_10(p[4*i+3]);
        out[5*i+0] = (uint8_t)(a0);
        out[5*i+1] = (uint8_t)((a0 >> 8) | (a1 << 2));
        out[5*i+2] = (uint8_t)((a1 >> 6) | (a2 << 4));
        out[5*i+3] = (uint8_t)((a2 >> 4) | (a3 << 6));
        out[5*i+4] = (uint8_t)((a3 >> 2));
    }
}

static inline uint32_t qp_digit_11(int16_t x)
{
    const uint64_t scaled = (uint64_t)(int64_t)x * 41285357u;
    return (uint32_t)(((scaled + 33554432u) >> 26) & 2047u);
}

static inline void qp_emit_11(uint8_t out[352], const int16_t p[256])
{
    for (unsigned i = 0; i < 32; ++i) {
        const uint32_t a0 = qp_digit_11(p[8*i+0]);
        const uint32_t a1 = qp_digit_11(p[8*i+1]);
        const uint32_t a2 = qp_digit_11(p[8*i+2]);
        const uint32_t a3 = qp_digit_11(p[8*i+3]);
        const uint32_t a4 = qp_digit_11(p[8*i+4]);
        const uint32_t a5 = qp_digit_11(p[8*i+5]);
        const uint32_t a6 = qp_digit_11(p[8*i+6]);
        const uint32_t a7 = qp_digit_11(p[8*i+7]);
        out[11*i+0] = (uint8_t)(a0);
        out[11*i+1] = (uint8_t)((a0 >> 8) | (a1 << 3));
        out[11*i+2] = (uint8_t)((a1 >> 5) | (a2 << 6));
        out[11*i+3] = (uint8_t)((a2 >> 2));
        out[11*i+4] = (uint8_t)((a2 >> 10) | (a3 << 1));
        out[11*i+5] = (uint8_t)((a3 >> 7) | (a4 << 4));
        out[11*i+6] = (uint8_t)((a4 >> 4) | (a5 << 7));
        out[11*i+7] = (uint8_t)((a5 >> 1));
        out[11*i+8] = (uint8_t)((a5 >> 9) | (a6 << 2));
        out[11*i+9] = (uint8_t)((a6 >> 6) | (a7 << 5));
        out[11*i+10] = (uint8_t)((a7 >> 3));
    }
}
#endif
