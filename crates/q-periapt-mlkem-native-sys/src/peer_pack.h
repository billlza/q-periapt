/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Fold canonicalization into ciphertext compression. Each input is any
 * signed 16-bit coefficient. Unsigned wrap adds multiples of 2^d after
 * shifting, discarded by the final mask. Tested by research/mlkem-forward-ntt/prepared-public/portable/exhaustive.c.
 */
#ifndef QPN_PEER_PACK_H
#define QPN_PEER_PACK_H
#include <stdint.h>

static inline uint32_t qpn_peer_digit_4(int16_t x)
{
    const uint32_t scaled = (uint32_t)(int32_t)x * 161271u;
    return (uint32_t)(((scaled + 16777216u) >> 25) & 15u);
}

static inline void qpn_peer_emit_4(uint8_t out[128], const int16_t p[256])
{
    for (unsigned i = 0; i < 128; ++i) {
        const uint32_t a0 = qpn_peer_digit_4(p[2*i+0]);
        const uint32_t a1 = qpn_peer_digit_4(p[2*i+1]);
        out[i] = (uint8_t)(a0 | (a1 << 4));
    }
}

static inline uint32_t qpn_peer_digit_10(int16_t x)
{
    const uint64_t scaled = (uint64_t)(int64_t)x * 41285357u;
    return (uint32_t)(((scaled + 67108864u) >> 27) & 1023u);
}

static inline void qpn_peer_emit_10(uint8_t out[320], const int16_t p[256])
{
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t a0 = qpn_peer_digit_10(p[4*i+0]);
        const uint32_t a1 = qpn_peer_digit_10(p[4*i+1]);
        const uint32_t a2 = qpn_peer_digit_10(p[4*i+2]);
        const uint32_t a3 = qpn_peer_digit_10(p[4*i+3]);
        out[5*i+0] = (uint8_t)(a0);
        out[5*i+1] = (uint8_t)((a0 >> 8) | (a1 << 2));
        out[5*i+2] = (uint8_t)((a1 >> 6) | (a2 << 4));
        out[5*i+3] = (uint8_t)((a2 >> 4) | (a3 << 6));
        out[5*i+4] = (uint8_t)((a3 >> 2));
    }
}

#endif
