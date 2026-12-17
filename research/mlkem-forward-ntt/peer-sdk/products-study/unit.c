/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Benchmark only. All keys, coins and outputs are public test data. */
#include "mlkem_bridge_portable.c"

int measure(uint8_t *o, const uint8_t *p, const uint8_t *m, unsigned n, unsigned mode)
{
    for (unsigned i = 0; i < n; ++i) {
        int rc;
        if (mode == 4) {
            rc = QPN_MLKEM_BRIDGE(768_prepare_peer)(o, p);
        } else if (mode == 3) {
            qpn_matrix_measure(o, p + 1152);
            rc = 0;
        } else if (mode == 0)
            rc = QPN_MLKEM_BRIDGE(768_encapsulate_derand)(o, o + 1088, p, m);
        else if (mode == 1)
            rc = QPN_MLKEM_BRIDGE(768_apply_peer)(o, o + 1088, p, m);
        else
            rc = QPN_MLKEM_INTERNAL(768_enc_derand)(o, o + 1088, p, m);
        if (rc != 0) return rc;
        o += mode == 4 ? 6176 : mode == 3 ? 4608 : 1120;
        p += mode == 1 ? 6176 : 1184;
        m += 32;
    }
    return 0;
}

int generate(uint8_t *p, uint8_t *prep, const uint8_t *s, unsigned n)
{
    uint8_t secret[2400];
    for (unsigned i = 0; i < n; ++i) {
        if (QPN_MLKEM_BRIDGE(768_keypair_derand)(p, secret, s) != 0 ||
            QPN_MLKEM_BRIDGE(768_prepare_peer)(prep, p) != 0) return 1;
        p += 1184;
        prep += 6176;
        s += 64;
    }
    return 0;
}
