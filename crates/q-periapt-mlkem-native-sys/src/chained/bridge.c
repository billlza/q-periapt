/* SPDX-License-Identifier: Apache-2.0 OR MIT */

/* Keep the KEM and the Rust dispatch at the baseline ISA. The SCU helpers
 * are static. Both x86 bridges call the same pinned AVX2 codec assembly. */
#define QPN_MLKEM_BUILD_NATIVE_X86_64
#define QPN_MLKEM_BUILD_CHAINED
#define MLK_CONFIG_FILE "chained/config.h"
#include "mlkem_bridge.c"
