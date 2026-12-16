/* Experimental standalone comparison unit. No product symbols are linked from it. */
#include "mlkem_bridge_portable.c"
int qp_trial_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m, int fused);
int qp_trial_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m, int fused)
{
    if (fused) return QPN_MLKEM_BRIDGE(768_encapsulate_derand)(ct, ss, pk, m);
    return QPN_MLKEM_INTERNAL(768_enc_derand)(ct, ss, pk, m);
}
