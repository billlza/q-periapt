/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Regression test for the two existing portable/Arm archive entry points.
 * All input bytes are public ACVP vectors. No changes to the library. */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "mlkem_bridge.h"

QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_prepare_peer)(
    uint8_t out[6176], const uint8_t ek[1184]);
QPN_MLKEM_BRIDGE_API int QPN_MLKEM_BRIDGE(768_apply_peer)(
    uint8_t ct[1088], uint8_t ss[32], const uint8_t in[6176], const uint8_t m[32]);

void fixture_mark(uint8_t *p);
void fixture_result(uint8_t *p);
void fixture_control(const uint8_t *p);

int main(int argc, char **argv)
{
    uint8_t key[1184], coins[32] = {0}, expected[1120], out[1120], peer[6176];
    if (argc != 2) return 2;
    if (strcmp(argv[1], "control") == 0) {
        fixture_mark(coins);
        fixture_control(coins);
        puts("CONTROL marked=32");
        return 0;
    }
    const int prepared = strcmp(argv[1], "prepared") == 0;
    if (!prepared && strcmp(argv[1], "direct") != 0) return 3;
    for (unsigned i = 0; i < 25; ++i) {
        if (fread(key, 1, sizeof key, stdin) != sizeof key ||
            fread(coins, 1, sizeof coins, stdin) != sizeof coins ||
            fread(expected, 1, sizeof expected, stdin) != sizeof expected)
            return 4;
        if (prepared && QPN_MLKEM_BRIDGE(768_prepare_peer)(peer, key) != 0)
            return 5;
        memset(out, 0, sizeof out);
        fixture_mark(coins);
        int rc = prepared ?
            QPN_MLKEM_BRIDGE(768_apply_peer)(out, out + 1088, peer, coins) :
            QPN_MLKEM_BRIDGE(768_encapsulate_derand)(out, out + 1088, key, coins);
        if (rc != 0) return 6;
        /* Check propagation to every shared-secret byte before releasing
         * the public test output for the full byte-for-byte comparison. */
        fixture_result(out + 1088);
        (void)VALGRIND_MAKE_MEM_DEFINED(out, 1088);
        (void)VALGRIND_MAKE_MEM_DEFINED(coins, sizeof coins);
        if (memcmp(out, expected, sizeof out) != 0) return 7;
    }
    if (fgetc(stdin) != EOF || ferror(stdin)) return 8;
    printf("MATCH mode=%s vectors=25 marked=32 result_flow=25\n", argv[1]);
    return 0;
}
