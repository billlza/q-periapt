/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include "mlkem_bridge_x86_64.c"

#define EXPORT __attribute__((visibility("default")))
EXPORT int qp_batch(unsigned method, unsigned n, const uint8_t *input, uint8_t *out);
EXPORT int qp_record(const uint8_t *pk, uint8_t *reference, uint8_t *candidate);

int qp_batch(unsigned method, unsigned n, const uint8_t *input, uint8_t *out)
{
    int rc;
    if (method > 1) return -100;
    for (unsigned i = 0; i < n; ++i) {
        const uint8_t *pk = input + (i % 25) * 1216u;
        if (method == 0)
            rc = QPN_MLKEM_BRIDGE(768_encapsulate_derand)(out, out + 1088, pk, pk + 1184);
        else
            rc = qp_row_enc(out, out + 1088, pk, pk + 1184);
        if (rc != 0) return rc;
        out += 1120;
    }
    return 0;
}

int qp_record(const uint8_t *pk, uint8_t *reference, uint8_t *candidate)
{
    return qp_check_record(pk, reference, candidate);
}
