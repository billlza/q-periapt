/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_UPSTREAM_COMPARISON_FIPS512_H
#define QPN_UPSTREAM_COMPARISON_FIPS512_H
#ifdef QPN_COMPARE_UPSTREAM_X1
#define MLK_FIPS202_X86_64_NEED_X1_AVX512
#define MLK_USE_NATIVE_FIPS202_X1
#endif
#ifdef QPN_COMPARE_RESEARCH_X4
#ifndef QPN_COMPARE_UPSTREAM_X1
#error The mixed comparison requires the upstream single-state permutation
#endif
#if !defined(__ASSEMBLER__)
#include "keccak_avx512.h"
#endif
#else
#define MLK_FIPS202_X86_64_NEED_X4_AVX512
#define MLK_USE_NATIVE_FIPS202_X4
#endif
#if !defined(__ASSEMBLER__)
#include "fips202/native/api.h"
#include "fips202/native/x86_64/src/fips202_native_x86_64.h"
#ifdef QPN_TEST_COUNT_NTT
#ifndef QPN_COMPARE_RESEARCH_X4
static unsigned long qpn_upstream_keccak_calls;
#endif
#ifdef QPN_COMPARE_UPSTREAM_X1
static unsigned long qpn_upstream_keccak_x1_calls;
#endif
#endif
/* The harness admits AVX-512F/VL/DQ and the original AVX2 prerequisites
 * before calling this library. C remains at the original baseline ISA. */
#ifndef QPN_COMPARE_RESEARCH_X4
MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x4_native(uint64_t *state)
{
#ifdef QPN_TEST_COUNT_NTT
    ++qpn_upstream_keccak_calls;
#endif
    mlk_keccak_f1600_x4_avx512_asm(state, mlk_keccakf1600_round_constants);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
#ifdef QPN_COMPARE_UPSTREAM_X1
MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x1_native(uint64_t *state)
{
#ifdef QPN_TEST_COUNT_NTT
    ++qpn_upstream_keccak_x1_calls;
#endif
    mlk_keccak_f1600_x1_avx512_asm(state, mlk_keccakf1600_round_constants);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
#endif
#endif
