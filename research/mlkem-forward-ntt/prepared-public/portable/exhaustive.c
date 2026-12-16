/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include <stdint.h>
#include <stdio.h>
#include "reduced.c"
int main(void)
{
    int32_t base;
    for (base = -32768; base < 32768; base += 256) {
        int16_t p[256];
        int32_t j;
        for (j = 0; j < 256; ++j)
            p[j] = (int16_t)(base + j);
        if (mlk_poly_reduce_native(p) != 0)
            return 1;
        for (j = 0; j < 256; ++j) {
            int32_t want = ((base + j) % 3329 + 3329) % 3329;
            if (p[j] != want)
                return 2;
        }
    }
    puts("PASS 65536 canonical residues");
    return 0;
}
