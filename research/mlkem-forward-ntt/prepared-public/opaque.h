/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * A process-local object holding only the decoded and expanded public key.
 * malloc does not guarantee the backend's over-alignment. */
#include <stdlib.h>
int MLK_ADD_PARAM_SET(qp_create_)(void **owner, const uint8_t ek[EK_LEN])
{
    *owner = NULL;
    PK_CONTEXT *key = aligned_alloc(_Alignof(PK_CONTEXT), sizeof(PK_CONTEXT));
    if (key == NULL) return MLK_ERR_OUT_OF_MEMORY;
    int rc = PREPARE(key, ek);
    if (rc != 0) {
        free(key);
        return rc;
    }
    *owner = key;
    return 0;
}

int MLK_ADD_PARAM_SET(qp_encap_)(const void *owner, const uint8_t m[32],
                                uint8_t ct[CT_LEN], uint8_t ss[32])
{
    return ENCAP(ct, ss, (const PK_CONTEXT *)owner, m);
}

void MLK_ADD_PARAM_SET(qp_drop_)(void *owner)
{
    free(owner);
}
