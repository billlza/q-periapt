/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_RESEARCH_NTT_CONFIG_H
#define QPN_RESEARCH_NTT_CONFIG_H
#include "mlkem_config.h"
#if defined(QPN_TEST_KECCAK_SSE2) && defined(QPN_TEST_KECCAK_AVX512)
#error Select exactly one research Keccak implementation
#endif
#ifdef QPN_TEST_FORWARD_NTT
#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLK_CONFIG_ARITH_BACKEND_FILE "profile.h"
#endif
#ifdef QPN_TEST_KECCAK_SSE2
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "keccak_sse2.h"
#endif
#ifdef QPN_TEST_KECCAK_AVX512
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#ifdef MLK_CONFIG_FIPS202_BACKEND_FILE
#undef MLK_CONFIG_FIPS202_BACKEND_FILE
#endif
#define MLK_CONFIG_FIPS202_BACKEND_FILE "keccak_avx512.h"
#endif
#endif
