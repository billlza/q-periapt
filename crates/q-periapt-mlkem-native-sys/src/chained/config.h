/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_CHAINED_CONFIG_H
#define QPN_CHAINED_CONFIG_H
#include "mlkem_config.h"
#undef MLK_CONFIG_ARITH_BACKEND_FILE
#define MLK_CONFIG_ARITH_BACKEND_FILE "chained/native.h"
#undef MLK_CONFIG_FIPS202_BACKEND_FILE
#define MLK_CONFIG_FIPS202_BACKEND_FILE "chained/fips202.h"
#endif
