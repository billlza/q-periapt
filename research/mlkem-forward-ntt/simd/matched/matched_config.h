/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_MATCHED_CONFIG_H
#define QPN_MATCHED_CONFIG_H
#include "upstream_config.h"
#undef MLK_CONFIG_ARITH_BACKEND_FILE
#define MLK_CONFIG_ARITH_BACKEND_FILE "matched_native.h"
#endif
