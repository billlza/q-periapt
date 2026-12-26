/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_RESEARCH_KECCAK_X1_AVX512_H
#define QPN_RESEARCH_KECCAK_X1_AVX512_H
#if !defined(QPN_RESEARCH_KECCAK_AVX512_H) || !defined(QPN_TEST_KECCAK_FUSED_THETA) || \
    !defined(QPN_TEST_KECCAK_INPLACE) || !defined(QPN_TEST_KECCAK_TRANSPOSE)
#error The single-state schedule requires the fused four-state comparison
#endif

/* Reuse the four-state round constants and schedule with one active word
 * per XMM register. The upstream x1 also fuses theta, but unrolls four
 * rounds in assembly. Here each iteration follows one fixed rho/pi cycle.
 * Every operation is independent across the two words in a register.
 * All indices, rotations, and loop bounds are public constants. */
#define QPN_X1_PARITY(a, b, c, d, e) \
    _mm_ternarylogic_epi64(_mm_ternarylogic_epi64(a, b, c, 0x96), d, e, 0x96)

#define QPN_X1_THETA(left, right, a, b, c, d, e) do { \
    const __m128i rot = _mm_rol_epi64(right, 1); \
    a = _mm_ternarylogic_epi64(a, left, rot, 0x96); \
    b = _mm_ternarylogic_epi64(b, left, rot, 0x96); \
    c = _mm_ternarylogic_epi64(c, left, rot, 0x96); \
    d = _mm_ternarylogic_epi64(d, left, rot, 0x96); \
    e = _mm_ternarylogic_epi64(e, left, rot, 0x96); \
} while (0)

#define QPN_X1_MOVE(dst, count) do { \
    const __m128i saved = dst; \
    dst = _mm_rol_epi64(carry, count); \
    carry = saved; \
} while (0)

#define QPN_X1_CHI(a, b, c, d, e) do { \
    const __m128i first = a; \
    const __m128i second = b; \
    a = _mm_ternarylogic_epi64(a, b, c, 0xd2); \
    b = _mm_ternarylogic_epi64(b, c, d, 0xd2); \
    c = _mm_ternarylogic_epi64(c, d, e, 0xd2); \
    d = _mm_ternarylogic_epi64(d, e, first, 0xd2); \
    e = _mm_ternarylogic_epi64(e, first, second, 0xd2); \
} while (0)

static __attribute__((noinline, target("avx512f,avx512vl")))
void qpn_keccak_avx512_one(uint64_t state[25])
{
#define QPN_X1_LOAD(i) __m128i a##i = _mm_loadu_si64(state + (i))
    QPN_X1_LOAD(0);  QPN_X1_LOAD(1);  QPN_X1_LOAD(2);  QPN_X1_LOAD(3);  QPN_X1_LOAD(4);
    QPN_X1_LOAD(5);  QPN_X1_LOAD(6);  QPN_X1_LOAD(7);  QPN_X1_LOAD(8);  QPN_X1_LOAD(9);
    QPN_X1_LOAD(10); QPN_X1_LOAD(11); QPN_X1_LOAD(12); QPN_X1_LOAD(13); QPN_X1_LOAD(14);
    QPN_X1_LOAD(15); QPN_X1_LOAD(16); QPN_X1_LOAD(17); QPN_X1_LOAD(18); QPN_X1_LOAD(19);
    QPN_X1_LOAD(20); QPN_X1_LOAD(21); QPN_X1_LOAD(22); QPN_X1_LOAD(23); QPN_X1_LOAD(24);
#undef QPN_X1_LOAD
    for (unsigned round = 0; round < 24; ++round) {
        /* Read every column before updating any of them. */
        const __m128i c0 = QPN_X1_PARITY(a0, a5, a10, a15, a20);
        const __m128i c1 = QPN_X1_PARITY(a1, a6, a11, a16, a21);
        const __m128i c2 = QPN_X1_PARITY(a2, a7, a12, a17, a22);
        const __m128i c3 = QPN_X1_PARITY(a3, a8, a13, a18, a23);
        const __m128i c4 = QPN_X1_PARITY(a4, a9, a14, a19, a24);
        QPN_X1_THETA(c4, c1, a0, a5, a10, a15, a20);
        QPN_X1_THETA(c0, c2, a1, a6, a11, a16, a21);
        QPN_X1_THETA(c1, c3, a2, a7, a12, a17, a22);
        QPN_X1_THETA(c2, c4, a3, a8, a13, a18, a23);
        QPN_X1_THETA(c3, c0, a4, a9, a14, a19, a24);

        /* Start at (1,0), visit (y,2x+3y mod 5), and leave (0,0) fixed. */
        __m128i carry = a1;
        QPN_X1_MOVE(a10, 1);  QPN_X1_MOVE(a7, 3);   QPN_X1_MOVE(a11, 6);
        QPN_X1_MOVE(a17, 10); QPN_X1_MOVE(a18, 15); QPN_X1_MOVE(a3, 21);
        QPN_X1_MOVE(a5, 28);  QPN_X1_MOVE(a16, 36); QPN_X1_MOVE(a8, 45);
        QPN_X1_MOVE(a21, 55); QPN_X1_MOVE(a24, 2);  QPN_X1_MOVE(a4, 14);
        QPN_X1_MOVE(a15, 27); QPN_X1_MOVE(a23, 41); QPN_X1_MOVE(a19, 56);
        QPN_X1_MOVE(a13, 8);  QPN_X1_MOVE(a12, 25); QPN_X1_MOVE(a2, 43);
        QPN_X1_MOVE(a20, 62); QPN_X1_MOVE(a14, 18); QPN_X1_MOVE(a22, 39);
        QPN_X1_MOVE(a9, 61);  QPN_X1_MOVE(a6, 20);
        a1 = _mm_rol_epi64(carry, 44);

        QPN_X1_CHI(a0, a1, a2, a3, a4);
        QPN_X1_CHI(a5, a6, a7, a8, a9);
        QPN_X1_CHI(a10, a11, a12, a13, a14);
        QPN_X1_CHI(a15, a16, a17, a18, a19);
        QPN_X1_CHI(a20, a21, a22, a23, a24);
        a0 = _mm_xor_si128(a0, _mm_set1_epi64x((long long)qpn_keccak_round_constants[round]));
    }
#define QPN_X1_STORE(i) _mm_storeu_si64(state + (i), a##i)
    QPN_X1_STORE(0);  QPN_X1_STORE(1);  QPN_X1_STORE(2);  QPN_X1_STORE(3);  QPN_X1_STORE(4);
    QPN_X1_STORE(5);  QPN_X1_STORE(6);  QPN_X1_STORE(7);  QPN_X1_STORE(8);  QPN_X1_STORE(9);
    QPN_X1_STORE(10); QPN_X1_STORE(11); QPN_X1_STORE(12); QPN_X1_STORE(13); QPN_X1_STORE(14);
    QPN_X1_STORE(15); QPN_X1_STORE(16); QPN_X1_STORE(17); QPN_X1_STORE(18); QPN_X1_STORE(19);
    QPN_X1_STORE(20); QPN_X1_STORE(21); QPN_X1_STORE(22); QPN_X1_STORE(23); QPN_X1_STORE(24);
#undef QPN_X1_STORE
}

#undef QPN_X1_PARITY
#undef QPN_X1_THETA
#undef QPN_X1_MOVE
#undef QPN_X1_CHI
#endif
