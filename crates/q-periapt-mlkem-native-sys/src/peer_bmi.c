/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Compile the pinned scalar permutation in isolation. Only this object
 * admits BMI1. The public API and its CPU check stay in the baseline SCU.
 */
#if !defined(__x86_64__) || !defined(__linux__) || !defined(__BMI__)
#error The scalar BMI1 permutation requires an x86-64 Linux BMI1 build
#endif

#define QPN_MLKEM_BUILD_PORTABLE
#define MLK_CONFIG_FILE "mlkem_config.h"
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_SERIAL_FIPS202_ONLY
#include "mlkem_config.h"
#undef MLK_CONFIG_INTERNAL_API_QUALIFIER
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static inline
#include "src/fips202/keccakf1600.c"

void qpn_mlkem_bridge_v2_0_0_peer_permute_bmi(uint64_t state[25]);

void qpn_mlkem_bridge_v2_0_0_peer_permute_bmi(uint64_t state[25])
{
    mlk_keccakf1600_permute(state);
}
