/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Public and deterministic test inputs only. No private keys or real traffic.
 * A zero reuse count measures the steady state over 25 pre-expanded keys.
 */
static __attribute__((noinline)) uint64_t MEASURE(
    unsigned prepared, unsigned reuse, unsigned block, uint8_t pk[KEYS][EK_LEN],
    const PK_CONTEXT hot[KEYS], uint8_t result[CALLS][CT_LEN + 32])
{
    PK_CONTEXT temporary;
    uint64_t start = now();
    for (unsigned i = 0; i < CALLS; ++i) {
        unsigned index = (block + (reuse ? i / reuse : i)) % KEYS;
        uint8_t *c = result[i], *k = c + CT_LEN;
        const uint8_t *m = messages[block][i];
        if (prepared) {
            if (reuse && i % reuse == 0) CHECK(PREPARE(&temporary, pk[index]) == 0);
            CHECK(ENCAP(c, k, reuse ? &temporary : &hot[index], m) == 0);
        } else {
            CHECK(mlk_kem_enc_derand(c, k, pk[index], m, NULL) == 0);
        }
    }
    return now() - start;
}

static void RUN(uint32_t *seed)
{
    static uint8_t pk[KEYS][EK_LEN], a[CALLS][CT_LEN + 32], b[CALLS][CT_LEN + 32];
    static PK_CONTEXT hot[KEYS];
    uint8_t invalid[EK_LEN], m[32], expected[CT_LEN + 32], zero[CT_LEN + 32] = {0};
    for (unsigned i = 0; i < KEYS; i++) {
        read_exact(pk[i], EK_LEN);
        read_exact(m, 32);
        read_exact(expected, sizeof(expected));
        CHECK(PREPARE(&hot[i], pk[i]) == 0);
        CHECK(ENCAP(a[0], a[0] + CT_LEN, &hot[i], m) == 0);
        CHECK(!memcmp(a[0], expected, sizeof(expected)));
        CHECK(mlk_kem_enc_derand(b[0], b[0] + CT_LEN, pk[i], m, NULL) == 0);
        CHECK(!memcmp(b[0], expected, sizeof(expected)));
        memcpy(invalid, pk[i], EK_LEN);
        invalid[0] = 0x01; /* First 12-bit coefficient is 3329. */
        invalid[1] = (uint8_t)((invalid[1] & 0xf0) | 0x0d);
        PK_CONTEXT bad = hot[i];
        CHECK(PREPARE(&bad, invalid) == MLK_ERR_INVALID_PK);
        CHECK(ENCAP(a[0], a[0] + CT_LEN, &bad, m) == MLK_ERR_INVALID_PK);
        CHECK(!memcmp(a[0], zero, sizeof(zero)));
    }
    read_exact(messages, sizeof(messages));
    fprintf(stderr, "%d: 25 ACVP pairs, 25 failed reinitializations, %zu bytes per key\n",
            MLK_CONFIG_PARAMETER_SET, sizeof(PK_CONTEXT));
    for (unsigned reuse = 0; reuse <= 8; reuse = reuse ? reuse * 2 : 1) {
        unsigned first[BLOCKS];
        for (unsigned j = 0; j < BLOCKS; ++j) first[j] = j % 2;
        for (unsigned j = BLOCKS - 1; j > 0; --j) {
            unsigned k = random_order(seed) % (j + 1);
            unsigned t = first[j]; first[j] = first[k]; first[k] = t;
        }
        for (int j = -2; j < BLOCKS; j++) {
            unsigned block = j < 0 ? 0 : (unsigned)j;
            uint64_t t[2];
            for (unsigned part = 0; part < 2; ++part) {
                unsigned side = part ^ first[block];
                t[side] = MEASURE(side, reuse, block, pk, hot, side ? b : a);
            }
            CHECK(!memcmp(a, b, sizeof(a)));
            if (j >= 0) printf("%d,%u,%d,%u,%" PRIu64 ",%" PRIu64 ",%d,%zu\n",
                MLK_CONFIG_PARAMETER_SET, reuse, j, first[block], t[0], t[1], CALLS, sizeof(PK_CONTEXT));
        }
    }
}
