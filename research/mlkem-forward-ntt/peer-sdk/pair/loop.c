/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include "mlkem_bridge_portable.c"

int prepare(uint8_t *ctx, const uint8_t *keys)
{
    for (unsigned i = 0; i < 25; ++i)
        if (QPN_MLKEM_BRIDGE(768_prepare_peer)(ctx + i*6176, keys + i*1184))
            return 1;
    return 0;
}

int batch(uint8_t *out, const uint8_t *ctx, const uint8_t *messages, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        uint8_t *const ct = out + 1120*i;
        if (QPN_MLKEM_BRIDGE(768_apply_peer)(ct, ct+1088, ctx + 6176*(i%25), messages + 32*i))
            return 1;
    }
    return 0;
}
