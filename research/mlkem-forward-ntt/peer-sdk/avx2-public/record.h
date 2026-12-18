/* SPDX-License-Identifier: Apache-2.0 OR MIT */
static int qp_check_record(const uint8_t *pk, uint8_t *reference, uint8_t *candidate)
{
    mlk_polymat a, b;
    uint8_t seed[32];
    int rc = mlk_kem_check_pk(pk, NULL);
    if (rc != 0) return rc;
    mlk_memcpy(seed, pk + 1152, sizeof(seed));
    mlk_gen_matrix(&a, seed, 1);
    mlk_hash_h(reference + 4608, pk, 1184);
    qp_row_expand(&b, candidate + 4608, pk);
    mlk_memcpy(reference, &a, sizeof(a));
    mlk_memcpy(candidate, &b, sizeof(b));
    return 0;
}
