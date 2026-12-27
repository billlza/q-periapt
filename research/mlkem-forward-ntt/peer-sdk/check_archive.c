/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Link the exact archive built by Cargo. All inputs are public ACVP fixtures. */
#include <stdio.h>
#include <string.h>
#include "mlkem_bridge.h"

QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_prepare_peer)(
    uint8_t out[6176], const uint8_t ek[1184]);
QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_apply_peer)(
    uint8_t ct[1088], uint8_t ss[32], const uint8_t in[6176], const uint8_t m[32]);

int main(void)
{
    uint8_t key[1184], coins[32], want[1120], got[1120], peer[6176];
    for (unsigned i = 0; i < 25; ++i) {
        if (fread(key, 1, sizeof(key), stdin) != sizeof(key) ||
            fread(coins, 1, sizeof(coins), stdin) != sizeof(coins) ||
            fread(want, 1, sizeof(want), stdin) != sizeof(want))
            return 1;
        if (QPN_MLKEM_BRIDGE(768_encapsulate_derand)(got, got + 1088, key, coins) != 0 ||
            memcmp(got, want, sizeof(got)) != 0)
            return 2;
        memset(got, 0, sizeof(got));
        if (QPN_MLKEM_BRIDGE(768_prepare_peer)(peer, key) != 0 ||
            QPN_MLKEM_BRIDGE(768_apply_peer)(got, got + 1088, peer, coins) != 0 ||
            memcmp(got, want, sizeof(got)) != 0)
            return 3;
        key[0] = 1;
        key[1] = (uint8_t)((key[1] & 240u) | 13u);
        if (QPN_MLKEM_BRIDGE(768_prepare_peer)(peer, key) != -4 ||
            QPN_MLKEM_BRIDGE(768_encapsulate_derand)(got, got + 1088, key, coins) != -4)
            return 4;
    }
    if (fgetc(stdin) != EOF || ferror(stdin)) return 5;
    puts("PASS Cargo release archive, 25 ACVP and 25 noncanonical keys in each of two modes");
    return 0;
}
