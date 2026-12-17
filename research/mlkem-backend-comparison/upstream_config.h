/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_UPSTREAM_COMPARISON_CONFIG_H
#define QPN_UPSTREAM_COMPARISON_CONFIG_H
#include "mlkem_config.h"
/* Keep the owned AVX2 arithmetic and baseline C compilation. Only the
 * four-state Keccak entry is replaced by the unchanged vendored assembly. */
#undef MLK_CONFIG_FIPS202_BACKEND_FILE
#define MLK_CONFIG_FIPS202_BACKEND_FILE "upstream_fips512.h"
#endif
