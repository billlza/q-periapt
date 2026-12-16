/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "serial_direct_both.c"

#define REQUIRE(expr) do { if (!(expr)) { fprintf(stderr,"check failed on line %d\n", __LINE__); return 1; } } while (0)

static int32_t root(unsigned k)
{
    int32_t z = 1;
    for (unsigned b = 0; b < 7; ++b) {
        z = (z * z) % 3329;
        if ((k >> b) & 1u) z = (z * 17) % 3329;
    }
    return z;
}

static int verify(const int16_t input[256], int inverse)
{
    int16_t p[256];
    int32_t ref[256];
    memcpy(p, input, sizeof(p));
    /* 512 * 128 = 2^16. Use the original roots, no Montgomery steps. */
    for (unsigned i = 0; i < 256; ++i)
        ref[i] = ((int32_t)input[i] * (inverse ? 512 : 1)) % 3329;
    for (unsigned level = 0; level < 7; ++level) {
        unsigned len = inverse ? (2u << level) : (128u >> level);
        unsigned k = inverse ? 256u / len : 128u / len;
        for (unsigned base = 0; base < 256; base += 2 * len) {
            int32_t z = root(inverse ? --k : k++);
            for (unsigned j = base; j < base + len; ++j) {
                int32_t a = ref[j], b = ref[j + len];
                ref[j] = (inverse ? a + b : a + b*z) % 3329;
                ref[j + len] = (inverse ? (b-a)*z : a - b*z) % 3329;
            }
        }
    }
    REQUIRE((inverse ? mlk_intt_native(p) : mlk_ntt_native(p)) == 0);
    for (unsigned i = 0; i < 256; ++i) {
        REQUIRE(((int32_t)p[i] - ref[i]) % 3329 == 0);
        int32_t limit = inverse ? 5000 : 20829;
        REQUIRE(-limit < p[i] && p[i] < limit);
    }
    return 0;
}

int main(void)
{
    for (int32_t x = -20000; x <= 20000; ++x) {
        int16_t t = qp_center((int16_t)x);
        REQUIRE(t >= -1664 && t <= 1664 && (t-x) % 3329 == 0);
    }
    for (unsigned i = 0; i <= 128; ++i) {
        const int16_t z = i == 128 ? 1441 : qp_root[i];
        int32_t factor = i == 128 ? 512 : root(i);
        for (int32_t x = -32768; x <= 32767; ++x) {
            int32_t t = qp_mont((int16_t)x, z);
            REQUIRE(t > -2500 && t < 2500 && (t-x*factor) % 3329 == 0);
        }
    }
    puts("PASS 40001 centered inputs and 129 x 65536 Montgomery products");
    uint32_t state = 203040;
    for (unsigned n = 0; n < 4096; ++n) {
        int16_t f[256], g[256];
        for (unsigned j = 0; j < 256; ++j) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            f[j] = (int16_t)((int32_t)(state % 6657u) - 3328);
            g[j] = (int16_t)((int32_t)(state >> 16) - 32768);
            if (n < 3) {
                int hi = n == 2 ? (int)(j & 1u) : (int)n;
                f[j] = hi ? 3328 : -3328;
                g[j] = hi ? INT16_MAX : INT16_MIN;
            } else if (n < 259) {
                f[j] = n == j+3 ? 1 : 0;
                g[j] = n == j+3 ? 1 : 0;
            }
        }
        REQUIRE(verify(f, 0) == 0 && verify(g, 1) == 0);
    }
    puts("PASS 4096 forward and 4096 inverse vectors, including every basis vector");
    return 0;
}
