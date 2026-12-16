/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Exercise the SDK's 64-bit portable path even on native ARM hosts.
 * All byte strings are deterministic public fixtures.
 */
#include <stdio.h>
#include <string.h>
#include "mlkem_bridge_portable.c"

#define REQUIRE(cond) do { if (!(cond)) { fprintf(stderr, "check failed on line %d\n", __LINE__); return 1; } } while (0)

static int compare_bits(const uint8_t *out, const int16_t p[256], unsigned d)
{
    for (unsigned i = 0; i < 256; ++i) {
        const uint32_t x = (uint32_t)(((int32_t)p[i] % 3329 + 3329) % 3329);
        const uint32_t want = (((x << d) + 1664u) / 3329u) & ((1u << d) - 1u);
        uint32_t got = 0;
        for (unsigned b = 0; b < d; ++b) {
            const unsigned k = d*i + b;
            got |= (((uint32_t)out[k/8] >> (k%8)) & 1u) << b;
        }
        REQUIRE(want == got);
    }
    return 0;
}

int main(void)
{
    int16_t p[256];
    uint8_t buf[320], pk[1184], ctx[6176], m[32], a[1120], b[1120];
    for (int32_t base = -32768; base < 32768; base += 256) {
        for (unsigned off = 0; off < 4; ++off) {
            for (unsigned j = 0; j < 256; ++j)
                p[j] = (int16_t)(base + (int32_t)((j + off) % 256));
            qpn_peer_emit_4(buf, p);
            REQUIRE(compare_bits(buf, p, 4) == 0);
            qpn_peer_emit_10(buf, p);
            REQUIRE(compare_bits(buf, p, 10) == 0);
        }
    }
    puts("PASS 65536 signed coefficients x 4 offsets x 2 SDK widths");
    for (unsigned i = 0; i < 25; ++i) {
        REQUIRE(fread(pk, 1, sizeof(pk), stdin) == sizeof(pk));
        REQUIRE(fread(m, 1, sizeof(m), stdin) == sizeof(m));
        REQUIRE(fread(a, 1, sizeof(a), stdin) == sizeof(a));
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(ctx, pk) == 0);
        REQUIRE(QPN_MLKEM_BRIDGE(768_apply_peer)(b, b + 1088, ctx, m) == 0);
        REQUIRE(memcmp(a, b, sizeof(a)) == 0);
        for (unsigned j = 0; j < 512; ++j) {
            REQUIRE(fread(m, 1, sizeof(m), stdin) == sizeof(m));
            REQUIRE(QPN_MLKEM_BRIDGE(768_encapsulate_derand)(a, a + 1088, pk, m) == 0);
            REQUIRE(QPN_MLKEM_BRIDGE(768_apply_peer)(b, b + 1088, ctx, m) == 0);
            REQUIRE(memcmp(a, b, sizeof(a)) == 0);
        }
        pk[0] = 1;
        pk[1] = (uint8_t)((pk[1] & 240u) | 13u);
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(ctx, pk) == -4);
    }
    REQUIRE(fgetc(stdin) == EOF && !ferror(stdin));
    puts("PASS 25 ACVP vectors, 12800 paired outputs and 25 noncanonical public keys");
    return 0;
}
