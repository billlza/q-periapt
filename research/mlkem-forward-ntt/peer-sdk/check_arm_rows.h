/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Compare every byte of the public matrix and digest with the pinned
 * upstream implementation, including extra SHAKE128 blocks. */
static int qpn_test_public_rows(void)
{
#ifndef QPN_ARM_PUBLIC_ROWS
#error Expected the AArch64 Linux public row path
#endif
    uint8_t pk[1184], hash[32], reference[32];
    mlk_polymat rows, expected;
    uint32_t v = 719;
    for (unsigned it = 0; it < 1024; ++it) {
        for (unsigned j = 0; j < 1184; ++j) {
            v = v * 1664525u + 1013904223u;
            pk[j] = (uint8_t)(v >> 24);
        }
        qpn_arm_public_rows(&rows, hash, pk);
        mlk_gen_matrix(&expected, pk + 1152, 1);
        mlk_hash_h(reference, pk, 1184);
        if (memcmp(hash, reference, 32) || memcmp(&rows, &expected, sizeof(rows))) return 1;
    }
    return 0;
}
