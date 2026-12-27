/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_RESEARCH_KECCAK_AVX512_H
#define QPN_RESEARCH_KECCAK_AVX512_H
#if !defined(__x86_64__) || !defined(__SSE2__)
#error This research permutation requires baseline x86-64 with isolated AVX-512 functions
#endif
/* Four independent FIPS 202 states occupy 256-bit vector lanes. AVX-512F/VL
 * supply 32 vector registers, one-instruction rotates, and ternary logic.
 * The harness checks CPU and OS support before invoking this research profile. */
#include <immintrin.h>
#include <stdint.h>
#define MLK_USE_NATIVE_FIPS202_X4
#include "fips202/native/api.h"
static const uint64_t qpn_keccak_round_constants[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082), UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088), UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b), UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080), UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008),
};

#ifdef QPN_TEST_KECCAK_REGISTERS
/* Both entry points receive the same immutable FIPS 202 round table. */
void qpn_register_x4(uint64_t *state, const uint64_t *constants);
#define qpn_keccak_avx512_four(state) qpn_register_x4((state), qpn_keccak_round_constants)
#else
#ifdef QPN_TEST_KECCAK_TRANSPOSE
/* Transpose four fixed public-index state slices using unaligned vector I/O.
 * Each tile is its own inverse; the last word of each state stays scalar. */
static __attribute__((always_inline, target("avx512f,avx512vl"))) inline
void qpn_keccak_load_tile(const uint64_t *state, __m256i *a, __m256i *b,
                          __m256i *c, __m256i *d)
{
    const __m256i r0 = _mm256_loadu_si256((const __m256i_u *)(state));
    const __m256i r1 = _mm256_loadu_si256((const __m256i_u *)(state + 25));
    const __m256i r2 = _mm256_loadu_si256((const __m256i_u *)(state + 50));
    const __m256i r3 = _mm256_loadu_si256((const __m256i_u *)(state + 75));
    const __m256i t0 = _mm256_unpacklo_epi64(r0, r1);
    const __m256i t1 = _mm256_unpackhi_epi64(r0, r1);
    const __m256i t2 = _mm256_unpacklo_epi64(r2, r3);
    const __m256i t3 = _mm256_unpackhi_epi64(r2, r3);
    *a = _mm256_permute2x128_si256(t0, t2, 0x20);
    *b = _mm256_permute2x128_si256(t1, t3, 0x20);
    *c = _mm256_permute2x128_si256(t0, t2, 0x31);
    *d = _mm256_permute2x128_si256(t1, t3, 0x31);
}

static __attribute__((always_inline, target("avx512f,avx512vl"))) inline
void qpn_keccak_store_tile(uint64_t *state, __m256i a, __m256i b,
                           __m256i c, __m256i d)
{
    const __m256i t0 = _mm256_unpacklo_epi64(a, b);
    const __m256i t1 = _mm256_unpackhi_epi64(a, b);
    const __m256i t2 = _mm256_unpacklo_epi64(c, d);
    const __m256i t3 = _mm256_unpackhi_epi64(c, d);
    _mm256_storeu_si256((__m256i_u *)(state),
                       _mm256_permute2x128_si256(t0, t2, 0x20));
    _mm256_storeu_si256((__m256i_u *)(state + 25),
                       _mm256_permute2x128_si256(t1, t3, 0x20));
    _mm256_storeu_si256((__m256i_u *)(state + 50),
                       _mm256_permute2x128_si256(t0, t2, 0x31));
    _mm256_storeu_si256((__m256i_u *)(state + 75),
                       _mm256_permute2x128_si256(t1, t3, 0x31));
}
#endif

static __attribute__((noinline, target("avx512f,avx512vl"))) void qpn_keccak_avx512_four(uint64_t *state)
{
#ifdef QPN_TEST_KECCAK_TRANSPOSE
    __m256i a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24;
    qpn_keccak_load_tile(state + 0, &a0, &a1, &a2, &a3);
    qpn_keccak_load_tile(state + 4, &a4, &a5, &a6, &a7);
    qpn_keccak_load_tile(state + 8, &a8, &a9, &a10, &a11);
    qpn_keccak_load_tile(state + 12, &a12, &a13, &a14, &a15);
    qpn_keccak_load_tile(state + 16, &a16, &a17, &a18, &a19);
    qpn_keccak_load_tile(state + 20, &a20, &a21, &a22, &a23);
    a24 = _mm256_set_epi64x((long long)state[99], (long long)state[74],
                            (long long)state[49], (long long)state[24]);
#else
    __m256i a0 = _mm256_set_epi64x((long long)state[75], (long long)state[50],
                                       (long long)state[25], (long long)state[0]);
    __m256i a1 = _mm256_set_epi64x((long long)state[76], (long long)state[51],
                                       (long long)state[26], (long long)state[1]);
    __m256i a2 = _mm256_set_epi64x((long long)state[77], (long long)state[52],
                                       (long long)state[27], (long long)state[2]);
    __m256i a3 = _mm256_set_epi64x((long long)state[78], (long long)state[53],
                                       (long long)state[28], (long long)state[3]);
    __m256i a4 = _mm256_set_epi64x((long long)state[79], (long long)state[54],
                                       (long long)state[29], (long long)state[4]);
    __m256i a5 = _mm256_set_epi64x((long long)state[80], (long long)state[55],
                                       (long long)state[30], (long long)state[5]);
    __m256i a6 = _mm256_set_epi64x((long long)state[81], (long long)state[56],
                                       (long long)state[31], (long long)state[6]);
    __m256i a7 = _mm256_set_epi64x((long long)state[82], (long long)state[57],
                                       (long long)state[32], (long long)state[7]);
    __m256i a8 = _mm256_set_epi64x((long long)state[83], (long long)state[58],
                                       (long long)state[33], (long long)state[8]);
    __m256i a9 = _mm256_set_epi64x((long long)state[84], (long long)state[59],
                                       (long long)state[34], (long long)state[9]);
    __m256i a10 = _mm256_set_epi64x((long long)state[85], (long long)state[60],
                                       (long long)state[35], (long long)state[10]);
    __m256i a11 = _mm256_set_epi64x((long long)state[86], (long long)state[61],
                                       (long long)state[36], (long long)state[11]);
    __m256i a12 = _mm256_set_epi64x((long long)state[87], (long long)state[62],
                                       (long long)state[37], (long long)state[12]);
    __m256i a13 = _mm256_set_epi64x((long long)state[88], (long long)state[63],
                                       (long long)state[38], (long long)state[13]);
    __m256i a14 = _mm256_set_epi64x((long long)state[89], (long long)state[64],
                                       (long long)state[39], (long long)state[14]);
    __m256i a15 = _mm256_set_epi64x((long long)state[90], (long long)state[65],
                                       (long long)state[40], (long long)state[15]);
    __m256i a16 = _mm256_set_epi64x((long long)state[91], (long long)state[66],
                                       (long long)state[41], (long long)state[16]);
    __m256i a17 = _mm256_set_epi64x((long long)state[92], (long long)state[67],
                                       (long long)state[42], (long long)state[17]);
    __m256i a18 = _mm256_set_epi64x((long long)state[93], (long long)state[68],
                                       (long long)state[43], (long long)state[18]);
    __m256i a19 = _mm256_set_epi64x((long long)state[94], (long long)state[69],
                                       (long long)state[44], (long long)state[19]);
    __m256i a20 = _mm256_set_epi64x((long long)state[95], (long long)state[70],
                                       (long long)state[45], (long long)state[20]);
    __m256i a21 = _mm256_set_epi64x((long long)state[96], (long long)state[71],
                                       (long long)state[46], (long long)state[21]);
    __m256i a22 = _mm256_set_epi64x((long long)state[97], (long long)state[72],
                                       (long long)state[47], (long long)state[22]);
    __m256i a23 = _mm256_set_epi64x((long long)state[98], (long long)state[73],
                                       (long long)state[48], (long long)state[23]);
    __m256i a24 = _mm256_set_epi64x((long long)state[99], (long long)state[74],
                                       (long long)state[49], (long long)state[24]);
#endif
    for (unsigned round = 0; round < 24; ++round) {
        const __m256i c0 = _mm256_ternarylogic_epi64(
            _mm256_ternarylogic_epi64(a0, a5, a10, 0x96), a15, a20, 0x96);
        const __m256i c1 = _mm256_ternarylogic_epi64(
            _mm256_ternarylogic_epi64(a1, a6, a11, 0x96), a16, a21, 0x96);
        const __m256i c2 = _mm256_ternarylogic_epi64(
            _mm256_ternarylogic_epi64(a2, a7, a12, 0x96), a17, a22, 0x96);
        const __m256i c3 = _mm256_ternarylogic_epi64(
            _mm256_ternarylogic_epi64(a3, a8, a13, 0x96), a18, a23, 0x96);
        const __m256i c4 = _mm256_ternarylogic_epi64(
            _mm256_ternarylogic_epi64(a4, a9, a14, 0x96), a19, a24, 0x96);
#ifdef QPN_TEST_KECCAK_INPLACE
#ifdef QPN_TEST_KECCAK_FUSED_THETA
        /* 0x96 computes A[x,y] ^ C[x-1] ^ ROT(C[x+1], 1) directly.
         * All five column parities above still use the pre-theta state. */
        {
            const __m256i d = _mm256_rol_epi64(c1, 1);
            a0 = _mm256_ternarylogic_epi64(a0, c4, d, 0x96);
            a5 = _mm256_ternarylogic_epi64(a5, c4, d, 0x96);
            a10 = _mm256_ternarylogic_epi64(a10, c4, d, 0x96);
            a15 = _mm256_ternarylogic_epi64(a15, c4, d, 0x96);
            a20 = _mm256_ternarylogic_epi64(a20, c4, d, 0x96);
        }
        {
            const __m256i d = _mm256_rol_epi64(c2, 1);
            a1 = _mm256_ternarylogic_epi64(a1, c0, d, 0x96);
            a6 = _mm256_ternarylogic_epi64(a6, c0, d, 0x96);
            a11 = _mm256_ternarylogic_epi64(a11, c0, d, 0x96);
            a16 = _mm256_ternarylogic_epi64(a16, c0, d, 0x96);
            a21 = _mm256_ternarylogic_epi64(a21, c0, d, 0x96);
        }
        {
            const __m256i d = _mm256_rol_epi64(c3, 1);
            a2 = _mm256_ternarylogic_epi64(a2, c1, d, 0x96);
            a7 = _mm256_ternarylogic_epi64(a7, c1, d, 0x96);
            a12 = _mm256_ternarylogic_epi64(a12, c1, d, 0x96);
            a17 = _mm256_ternarylogic_epi64(a17, c1, d, 0x96);
            a22 = _mm256_ternarylogic_epi64(a22, c1, d, 0x96);
        }
        {
            const __m256i d = _mm256_rol_epi64(c4, 1);
            a3 = _mm256_ternarylogic_epi64(a3, c2, d, 0x96);
            a8 = _mm256_ternarylogic_epi64(a8, c2, d, 0x96);
            a13 = _mm256_ternarylogic_epi64(a13, c2, d, 0x96);
            a18 = _mm256_ternarylogic_epi64(a18, c2, d, 0x96);
            a23 = _mm256_ternarylogic_epi64(a23, c2, d, 0x96);
        }
        {
            const __m256i d = _mm256_rol_epi64(c0, 1);
            a4 = _mm256_ternarylogic_epi64(a4, c3, d, 0x96);
            a9 = _mm256_ternarylogic_epi64(a9, c3, d, 0x96);
            a14 = _mm256_ternarylogic_epi64(a14, c3, d, 0x96);
            a19 = _mm256_ternarylogic_epi64(a19, c3, d, 0x96);
            a24 = _mm256_ternarylogic_epi64(a24, c3, d, 0x96);
        }
#else
        {
            const __m256i d = _mm256_xor_si256(c4, _mm256_rol_epi64(c1, 1));
            a0 = _mm256_xor_si256(a0, d);
            a5 = _mm256_xor_si256(a5, d);
            a10 = _mm256_xor_si256(a10, d);
            a15 = _mm256_xor_si256(a15, d);
            a20 = _mm256_xor_si256(a20, d);
        }
        {
            const __m256i d = _mm256_xor_si256(c0, _mm256_rol_epi64(c2, 1));
            a1 = _mm256_xor_si256(a1, d);
            a6 = _mm256_xor_si256(a6, d);
            a11 = _mm256_xor_si256(a11, d);
            a16 = _mm256_xor_si256(a16, d);
            a21 = _mm256_xor_si256(a21, d);
        }
        {
            const __m256i d = _mm256_xor_si256(c1, _mm256_rol_epi64(c3, 1));
            a2 = _mm256_xor_si256(a2, d);
            a7 = _mm256_xor_si256(a7, d);
            a12 = _mm256_xor_si256(a12, d);
            a17 = _mm256_xor_si256(a17, d);
            a22 = _mm256_xor_si256(a22, d);
        }
        {
            const __m256i d = _mm256_xor_si256(c2, _mm256_rol_epi64(c4, 1));
            a3 = _mm256_xor_si256(a3, d);
            a8 = _mm256_xor_si256(a8, d);
            a13 = _mm256_xor_si256(a13, d);
            a18 = _mm256_xor_si256(a18, d);
            a23 = _mm256_xor_si256(a23, d);
        }
        {
            const __m256i d = _mm256_xor_si256(c3, _mm256_rol_epi64(c0, 1));
            a4 = _mm256_xor_si256(a4, d);
            a9 = _mm256_xor_si256(a9, d);
            a14 = _mm256_xor_si256(a14, d);
            a19 = _mm256_xor_si256(a19, d);
            a24 = _mm256_xor_si256(a24, d);
        }
#endif
        {
            __m256i carry = a1;
            __m256i next;
            next = a10;
            a10 = _mm256_rol_epi64(carry, 1);
            carry = next;
            next = a7;
            a7 = _mm256_rol_epi64(carry, 3);
            carry = next;
            next = a11;
            a11 = _mm256_rol_epi64(carry, 6);
            carry = next;
            next = a17;
            a17 = _mm256_rol_epi64(carry, 10);
            carry = next;
            next = a18;
            a18 = _mm256_rol_epi64(carry, 15);
            carry = next;
            next = a3;
            a3 = _mm256_rol_epi64(carry, 21);
            carry = next;
            next = a5;
            a5 = _mm256_rol_epi64(carry, 28);
            carry = next;
            next = a16;
            a16 = _mm256_rol_epi64(carry, 36);
            carry = next;
            next = a8;
            a8 = _mm256_rol_epi64(carry, 45);
            carry = next;
            next = a21;
            a21 = _mm256_rol_epi64(carry, 55);
            carry = next;
            next = a24;
            a24 = _mm256_rol_epi64(carry, 2);
            carry = next;
            next = a4;
            a4 = _mm256_rol_epi64(carry, 14);
            carry = next;
            next = a15;
            a15 = _mm256_rol_epi64(carry, 27);
            carry = next;
            next = a23;
            a23 = _mm256_rol_epi64(carry, 41);
            carry = next;
            next = a19;
            a19 = _mm256_rol_epi64(carry, 56);
            carry = next;
            next = a13;
            a13 = _mm256_rol_epi64(carry, 8);
            carry = next;
            next = a12;
            a12 = _mm256_rol_epi64(carry, 25);
            carry = next;
            next = a2;
            a2 = _mm256_rol_epi64(carry, 43);
            carry = next;
            next = a20;
            a20 = _mm256_rol_epi64(carry, 62);
            carry = next;
            next = a14;
            a14 = _mm256_rol_epi64(carry, 18);
            carry = next;
            next = a22;
            a22 = _mm256_rol_epi64(carry, 39);
            carry = next;
            next = a9;
            a9 = _mm256_rol_epi64(carry, 61);
            carry = next;
            next = a6;
            a6 = _mm256_rol_epi64(carry, 20);
            carry = next;
            a1 = _mm256_rol_epi64(carry, 44);
        }
        {
            const __m256i first = a0;
            const __m256i second = a1;
            a0 = _mm256_ternarylogic_epi64(a0, a1, a2, 0xd2);
            a1 = _mm256_ternarylogic_epi64(a1, a2, a3, 0xd2);
            a2 = _mm256_ternarylogic_epi64(a2, a3, a4, 0xd2);
            a3 = _mm256_ternarylogic_epi64(a3, a4, first, 0xd2);
            a4 = _mm256_ternarylogic_epi64(a4, first, second, 0xd2);
        }
        {
            const __m256i first = a5;
            const __m256i second = a6;
            a5 = _mm256_ternarylogic_epi64(a5, a6, a7, 0xd2);
            a6 = _mm256_ternarylogic_epi64(a6, a7, a8, 0xd2);
            a7 = _mm256_ternarylogic_epi64(a7, a8, a9, 0xd2);
            a8 = _mm256_ternarylogic_epi64(a8, a9, first, 0xd2);
            a9 = _mm256_ternarylogic_epi64(a9, first, second, 0xd2);
        }
        {
            const __m256i first = a10;
            const __m256i second = a11;
            a10 = _mm256_ternarylogic_epi64(a10, a11, a12, 0xd2);
            a11 = _mm256_ternarylogic_epi64(a11, a12, a13, 0xd2);
            a12 = _mm256_ternarylogic_epi64(a12, a13, a14, 0xd2);
            a13 = _mm256_ternarylogic_epi64(a13, a14, first, 0xd2);
            a14 = _mm256_ternarylogic_epi64(a14, first, second, 0xd2);
        }
        {
            const __m256i first = a15;
            const __m256i second = a16;
            a15 = _mm256_ternarylogic_epi64(a15, a16, a17, 0xd2);
            a16 = _mm256_ternarylogic_epi64(a16, a17, a18, 0xd2);
            a17 = _mm256_ternarylogic_epi64(a17, a18, a19, 0xd2);
            a18 = _mm256_ternarylogic_epi64(a18, a19, first, 0xd2);
            a19 = _mm256_ternarylogic_epi64(a19, first, second, 0xd2);
        }
        {
            const __m256i first = a20;
            const __m256i second = a21;
            a20 = _mm256_ternarylogic_epi64(a20, a21, a22, 0xd2);
            a21 = _mm256_ternarylogic_epi64(a21, a22, a23, 0xd2);
            a22 = _mm256_ternarylogic_epi64(a22, a23, a24, 0xd2);
            a23 = _mm256_ternarylogic_epi64(a23, a24, first, 0xd2);
            a24 = _mm256_ternarylogic_epi64(a24, first, second, 0xd2);
        }
#else
        const __m256i d0 = _mm256_xor_si256(c4, _mm256_rol_epi64(c1, 1));
        const __m256i d1 = _mm256_xor_si256(c0, _mm256_rol_epi64(c2, 1));
        const __m256i d2 = _mm256_xor_si256(c1, _mm256_rol_epi64(c3, 1));
        const __m256i d3 = _mm256_xor_si256(c2, _mm256_rol_epi64(c4, 1));
        const __m256i d4 = _mm256_xor_si256(c3, _mm256_rol_epi64(c0, 1));
        const __m256i b0 = _mm256_xor_si256(a0, d0);
        const __m256i b10 = _mm256_rol_epi64(_mm256_xor_si256(a1, d1), 1);
        const __m256i b20 = _mm256_rol_epi64(_mm256_xor_si256(a2, d2), 62);
        const __m256i b5 = _mm256_rol_epi64(_mm256_xor_si256(a3, d3), 28);
        const __m256i b15 = _mm256_rol_epi64(_mm256_xor_si256(a4, d4), 27);
        const __m256i b16 = _mm256_rol_epi64(_mm256_xor_si256(a5, d0), 36);
        const __m256i b1 = _mm256_rol_epi64(_mm256_xor_si256(a6, d1), 44);
        const __m256i b11 = _mm256_rol_epi64(_mm256_xor_si256(a7, d2), 6);
        const __m256i b21 = _mm256_rol_epi64(_mm256_xor_si256(a8, d3), 55);
        const __m256i b6 = _mm256_rol_epi64(_mm256_xor_si256(a9, d4), 20);
        const __m256i b7 = _mm256_rol_epi64(_mm256_xor_si256(a10, d0), 3);
        const __m256i b17 = _mm256_rol_epi64(_mm256_xor_si256(a11, d1), 10);
        const __m256i b2 = _mm256_rol_epi64(_mm256_xor_si256(a12, d2), 43);
        const __m256i b12 = _mm256_rol_epi64(_mm256_xor_si256(a13, d3), 25);
        const __m256i b22 = _mm256_rol_epi64(_mm256_xor_si256(a14, d4), 39);
        const __m256i b23 = _mm256_rol_epi64(_mm256_xor_si256(a15, d0), 41);
        const __m256i b8 = _mm256_rol_epi64(_mm256_xor_si256(a16, d1), 45);
        const __m256i b18 = _mm256_rol_epi64(_mm256_xor_si256(a17, d2), 15);
        const __m256i b3 = _mm256_rol_epi64(_mm256_xor_si256(a18, d3), 21);
        const __m256i b13 = _mm256_rol_epi64(_mm256_xor_si256(a19, d4), 8);
        const __m256i b14 = _mm256_rol_epi64(_mm256_xor_si256(a20, d0), 18);
        const __m256i b24 = _mm256_rol_epi64(_mm256_xor_si256(a21, d1), 2);
        const __m256i b9 = _mm256_rol_epi64(_mm256_xor_si256(a22, d2), 61);
        const __m256i b19 = _mm256_rol_epi64(_mm256_xor_si256(a23, d3), 56);
        const __m256i b4 = _mm256_rol_epi64(_mm256_xor_si256(a24, d4), 14);
        a0 = _mm256_ternarylogic_epi64(b0, b1, b2, 0xd2);
        a1 = _mm256_ternarylogic_epi64(b1, b2, b3, 0xd2);
        a2 = _mm256_ternarylogic_epi64(b2, b3, b4, 0xd2);
        a3 = _mm256_ternarylogic_epi64(b3, b4, b0, 0xd2);
        a4 = _mm256_ternarylogic_epi64(b4, b0, b1, 0xd2);
        a5 = _mm256_ternarylogic_epi64(b5, b6, b7, 0xd2);
        a6 = _mm256_ternarylogic_epi64(b6, b7, b8, 0xd2);
        a7 = _mm256_ternarylogic_epi64(b7, b8, b9, 0xd2);
        a8 = _mm256_ternarylogic_epi64(b8, b9, b5, 0xd2);
        a9 = _mm256_ternarylogic_epi64(b9, b5, b6, 0xd2);
        a10 = _mm256_ternarylogic_epi64(b10, b11, b12, 0xd2);
        a11 = _mm256_ternarylogic_epi64(b11, b12, b13, 0xd2);
        a12 = _mm256_ternarylogic_epi64(b12, b13, b14, 0xd2);
        a13 = _mm256_ternarylogic_epi64(b13, b14, b10, 0xd2);
        a14 = _mm256_ternarylogic_epi64(b14, b10, b11, 0xd2);
        a15 = _mm256_ternarylogic_epi64(b15, b16, b17, 0xd2);
        a16 = _mm256_ternarylogic_epi64(b16, b17, b18, 0xd2);
        a17 = _mm256_ternarylogic_epi64(b17, b18, b19, 0xd2);
        a18 = _mm256_ternarylogic_epi64(b18, b19, b15, 0xd2);
        a19 = _mm256_ternarylogic_epi64(b19, b15, b16, 0xd2);
        a20 = _mm256_ternarylogic_epi64(b20, b21, b22, 0xd2);
        a21 = _mm256_ternarylogic_epi64(b21, b22, b23, 0xd2);
        a22 = _mm256_ternarylogic_epi64(b22, b23, b24, 0xd2);
        a23 = _mm256_ternarylogic_epi64(b23, b24, b20, 0xd2);
        a24 = _mm256_ternarylogic_epi64(b24, b20, b21, 0xd2);
#endif
        a0 = _mm256_xor_si256(a0, _mm256_set1_epi64x((long long)qpn_keccak_round_constants[round]));
    }
#ifdef QPN_TEST_KECCAK_TRANSPOSE
    qpn_keccak_store_tile(state + 0, a0, a1, a2, a3);
    qpn_keccak_store_tile(state + 4, a4, a5, a6, a7);
    qpn_keccak_store_tile(state + 8, a8, a9, a10, a11);
    qpn_keccak_store_tile(state + 12, a12, a13, a14, a15);
    qpn_keccak_store_tile(state + 16, a16, a17, a18, a19);
    qpn_keccak_store_tile(state + 20, a20, a21, a22, a23);
    state[24] = (uint64_t)_mm256_extract_epi64(a24, 0);
    state[49] = (uint64_t)_mm256_extract_epi64(a24, 1);
    state[74] = (uint64_t)_mm256_extract_epi64(a24, 2);
    state[99] = (uint64_t)_mm256_extract_epi64(a24, 3);
#else
    state[0] = (uint64_t)_mm256_extract_epi64(a0, 0);
    state[25] = (uint64_t)_mm256_extract_epi64(a0, 1);
    state[50] = (uint64_t)_mm256_extract_epi64(a0, 2);
    state[75] = (uint64_t)_mm256_extract_epi64(a0, 3);
    state[1] = (uint64_t)_mm256_extract_epi64(a1, 0);
    state[26] = (uint64_t)_mm256_extract_epi64(a1, 1);
    state[51] = (uint64_t)_mm256_extract_epi64(a1, 2);
    state[76] = (uint64_t)_mm256_extract_epi64(a1, 3);
    state[2] = (uint64_t)_mm256_extract_epi64(a2, 0);
    state[27] = (uint64_t)_mm256_extract_epi64(a2, 1);
    state[52] = (uint64_t)_mm256_extract_epi64(a2, 2);
    state[77] = (uint64_t)_mm256_extract_epi64(a2, 3);
    state[3] = (uint64_t)_mm256_extract_epi64(a3, 0);
    state[28] = (uint64_t)_mm256_extract_epi64(a3, 1);
    state[53] = (uint64_t)_mm256_extract_epi64(a3, 2);
    state[78] = (uint64_t)_mm256_extract_epi64(a3, 3);
    state[4] = (uint64_t)_mm256_extract_epi64(a4, 0);
    state[29] = (uint64_t)_mm256_extract_epi64(a4, 1);
    state[54] = (uint64_t)_mm256_extract_epi64(a4, 2);
    state[79] = (uint64_t)_mm256_extract_epi64(a4, 3);
    state[5] = (uint64_t)_mm256_extract_epi64(a5, 0);
    state[30] = (uint64_t)_mm256_extract_epi64(a5, 1);
    state[55] = (uint64_t)_mm256_extract_epi64(a5, 2);
    state[80] = (uint64_t)_mm256_extract_epi64(a5, 3);
    state[6] = (uint64_t)_mm256_extract_epi64(a6, 0);
    state[31] = (uint64_t)_mm256_extract_epi64(a6, 1);
    state[56] = (uint64_t)_mm256_extract_epi64(a6, 2);
    state[81] = (uint64_t)_mm256_extract_epi64(a6, 3);
    state[7] = (uint64_t)_mm256_extract_epi64(a7, 0);
    state[32] = (uint64_t)_mm256_extract_epi64(a7, 1);
    state[57] = (uint64_t)_mm256_extract_epi64(a7, 2);
    state[82] = (uint64_t)_mm256_extract_epi64(a7, 3);
    state[8] = (uint64_t)_mm256_extract_epi64(a8, 0);
    state[33] = (uint64_t)_mm256_extract_epi64(a8, 1);
    state[58] = (uint64_t)_mm256_extract_epi64(a8, 2);
    state[83] = (uint64_t)_mm256_extract_epi64(a8, 3);
    state[9] = (uint64_t)_mm256_extract_epi64(a9, 0);
    state[34] = (uint64_t)_mm256_extract_epi64(a9, 1);
    state[59] = (uint64_t)_mm256_extract_epi64(a9, 2);
    state[84] = (uint64_t)_mm256_extract_epi64(a9, 3);
    state[10] = (uint64_t)_mm256_extract_epi64(a10, 0);
    state[35] = (uint64_t)_mm256_extract_epi64(a10, 1);
    state[60] = (uint64_t)_mm256_extract_epi64(a10, 2);
    state[85] = (uint64_t)_mm256_extract_epi64(a10, 3);
    state[11] = (uint64_t)_mm256_extract_epi64(a11, 0);
    state[36] = (uint64_t)_mm256_extract_epi64(a11, 1);
    state[61] = (uint64_t)_mm256_extract_epi64(a11, 2);
    state[86] = (uint64_t)_mm256_extract_epi64(a11, 3);
    state[12] = (uint64_t)_mm256_extract_epi64(a12, 0);
    state[37] = (uint64_t)_mm256_extract_epi64(a12, 1);
    state[62] = (uint64_t)_mm256_extract_epi64(a12, 2);
    state[87] = (uint64_t)_mm256_extract_epi64(a12, 3);
    state[13] = (uint64_t)_mm256_extract_epi64(a13, 0);
    state[38] = (uint64_t)_mm256_extract_epi64(a13, 1);
    state[63] = (uint64_t)_mm256_extract_epi64(a13, 2);
    state[88] = (uint64_t)_mm256_extract_epi64(a13, 3);
    state[14] = (uint64_t)_mm256_extract_epi64(a14, 0);
    state[39] = (uint64_t)_mm256_extract_epi64(a14, 1);
    state[64] = (uint64_t)_mm256_extract_epi64(a14, 2);
    state[89] = (uint64_t)_mm256_extract_epi64(a14, 3);
    state[15] = (uint64_t)_mm256_extract_epi64(a15, 0);
    state[40] = (uint64_t)_mm256_extract_epi64(a15, 1);
    state[65] = (uint64_t)_mm256_extract_epi64(a15, 2);
    state[90] = (uint64_t)_mm256_extract_epi64(a15, 3);
    state[16] = (uint64_t)_mm256_extract_epi64(a16, 0);
    state[41] = (uint64_t)_mm256_extract_epi64(a16, 1);
    state[66] = (uint64_t)_mm256_extract_epi64(a16, 2);
    state[91] = (uint64_t)_mm256_extract_epi64(a16, 3);
    state[17] = (uint64_t)_mm256_extract_epi64(a17, 0);
    state[42] = (uint64_t)_mm256_extract_epi64(a17, 1);
    state[67] = (uint64_t)_mm256_extract_epi64(a17, 2);
    state[92] = (uint64_t)_mm256_extract_epi64(a17, 3);
    state[18] = (uint64_t)_mm256_extract_epi64(a18, 0);
    state[43] = (uint64_t)_mm256_extract_epi64(a18, 1);
    state[68] = (uint64_t)_mm256_extract_epi64(a18, 2);
    state[93] = (uint64_t)_mm256_extract_epi64(a18, 3);
    state[19] = (uint64_t)_mm256_extract_epi64(a19, 0);
    state[44] = (uint64_t)_mm256_extract_epi64(a19, 1);
    state[69] = (uint64_t)_mm256_extract_epi64(a19, 2);
    state[94] = (uint64_t)_mm256_extract_epi64(a19, 3);
    state[20] = (uint64_t)_mm256_extract_epi64(a20, 0);
    state[45] = (uint64_t)_mm256_extract_epi64(a20, 1);
    state[70] = (uint64_t)_mm256_extract_epi64(a20, 2);
    state[95] = (uint64_t)_mm256_extract_epi64(a20, 3);
    state[21] = (uint64_t)_mm256_extract_epi64(a21, 0);
    state[46] = (uint64_t)_mm256_extract_epi64(a21, 1);
    state[71] = (uint64_t)_mm256_extract_epi64(a21, 2);
    state[96] = (uint64_t)_mm256_extract_epi64(a21, 3);
    state[22] = (uint64_t)_mm256_extract_epi64(a22, 0);
    state[47] = (uint64_t)_mm256_extract_epi64(a22, 1);
    state[72] = (uint64_t)_mm256_extract_epi64(a22, 2);
    state[97] = (uint64_t)_mm256_extract_epi64(a22, 3);
    state[23] = (uint64_t)_mm256_extract_epi64(a23, 0);
    state[48] = (uint64_t)_mm256_extract_epi64(a23, 1);
    state[73] = (uint64_t)_mm256_extract_epi64(a23, 2);
    state[98] = (uint64_t)_mm256_extract_epi64(a23, 3);
    state[24] = (uint64_t)_mm256_extract_epi64(a24, 0);
    state[49] = (uint64_t)_mm256_extract_epi64(a24, 1);
    state[74] = (uint64_t)_mm256_extract_epi64(a24, 2);
    state[99] = (uint64_t)_mm256_extract_epi64(a24, 3);
#endif
}

#endif /* QPN_TEST_KECCAK_REGISTERS */

#ifdef QPN_TEST_COUNT_NTT
static unsigned long qpn_test_keccak_calls;
#endif
MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x4_native(uint64_t *state)
{
#ifdef QPN_TEST_COUNT_NTT
    ++qpn_test_keccak_calls;
#endif
    qpn_keccak_avx512_four(state);
    return MLK_NATIVE_FUNC_SUCCESS;
}
#endif
