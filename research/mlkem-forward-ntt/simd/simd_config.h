/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_SIMD_CONFIG_H
#define QPN_SIMD_CONFIG_H
#include "mlkem_config.h"
#if defined(QPN_SSE_CONTROL) || defined(QPN_SIMD)
#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#ifdef QPN_SSE_CONTROL
#define MLK_CONFIG_ARITH_BACKEND_FILE "profile.h"
#else
#define MLK_CONFIG_ARITH_BACKEND_FILE "native_simd.h"
#endif
#endif
#ifdef QPN_TEST_KECCAK_REGISTERS
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "upstream_fips512.h"
#endif
#endif
