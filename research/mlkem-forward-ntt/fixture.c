/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* All test libraries use the shipping C bridge. The research arithmetic and
 * permutation profiles are selected explicitly. The wrappers give ctypes one signature
 * across the three parameter sets, and only the harness exports them. */
#ifdef QPN_TEST_UPSTREAM_AVX2
#define QPN_MLKEM_BUILD_NATIVE_X86_64
#else
#define QPN_MLKEM_BUILD_PORTABLE
#endif
#if defined(QPN_TEST_FORWARD_NTT) || defined(QPN_TEST_KECCAK_SSE2) || defined(QPN_TEST_KECCAK_AVX512)
#define MLK_CONFIG_FILE "config.h"
#else
#define MLK_CONFIG_FILE "mlkem_config.h"
#endif
#include "mlkem_bridge.c"
#include <string.h>

#define QPN_FIXTURE(K) \
int generate_##K(uint8_t *, uint8_t *, const uint8_t *); \
int encapsulate_##K(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *); \
int decapsulate_##K(uint8_t *, const uint8_t *, const uint8_t *); \
int generate_##K(uint8_t *pk, uint8_t *sk, const uint8_t *seed) \
{ return QPN_MLKEM_BRIDGE(K##_keypair_derand)(pk, sk, seed); } \
int encapsulate_##K(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *seed) \
{ return QPN_MLKEM_BRIDGE(K##_encapsulate_derand)(ct, ss, pk, seed); } \
int decapsulate_##K(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) \
{ return QPN_MLKEM_BRIDGE(K##_decapsulate)(ss, ct, sk); }

QPN_FIXTURE(512)
QPN_FIXTURE(768)
QPN_FIXTURE(1024)

int shake128_four(uint8_t *, uint8_t *, uint8_t *, uint8_t *, size_t,
                  const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *, size_t);
int shake128_four(uint8_t *out0, uint8_t *out1, uint8_t *out2, uint8_t *out3, size_t outlen,
                  const uint8_t *in0, const uint8_t *in1, const uint8_t *in2, const uint8_t *in3, size_t inlen)
{
    if (outlen % 168 != 0) return -1;
    mlk_shake128x4ctx state;
    QPN_MLKEM_INTERNAL(_shake128x4_absorb_once)(&state, in0, in1, in2, in3, inlen);
    QPN_MLKEM_INTERNAL(_shake128x4_squeezeblocks)(out0, out1, out2, out3, outlen / 168, &state);
    QPN_MLKEM_INTERNAL(_shake128x4_release)(&state);
    const uint8_t *bytes = (const uint8_t *)&state;
    for (size_t i = 0; i < sizeof(state); ++i) {
        if (bytes[i] != 0) return -1;
    }
    return 0;
}

int shake256_four(uint8_t *, uint8_t *, uint8_t *, uint8_t *, size_t,
                  const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *, size_t);
int shake256_four(uint8_t *out0, uint8_t *out1, uint8_t *out2, uint8_t *out3, size_t outlen,
                  const uint8_t *in0, const uint8_t *in1, const uint8_t *in2, const uint8_t *in3, size_t inlen)
{
    QPN_MLKEM_INTERNAL(_shake256x4)(out0, out1, out2, out3, outlen, in0, in1, in2, in3, inlen);
    return 0;
}

#if defined(QPN_TEST_KECCAK_SSE2) || defined(QPN_TEST_KECCAK_AVX512)
int keccak_x4(uint64_t *state);
int keccak_x4(uint64_t *state) { return mlk_keccak_f1600_x4_native(state); }
#ifdef QPN_TEST_COUNT_NTT
unsigned long observed_keccak_calls(void);
unsigned long observed_keccak_calls(void) { return qpn_test_keccak_calls; }
#endif
#endif

#ifdef QPN_TEST_KECCAK_AVX512
int fixture_cpu_supports_avx512(void);
int fixture_cpu_supports_avx512(void)
{
    return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl");
}
#endif

#ifdef QPN_TEST_UPSTREAM_AVX2
/* The compiler built-in includes the OS support needed for XMM/YMM state. */
int fixture_cpu_supports_avx2(void);
int fixture_cpu_supports_avx2(void)
{
    return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi2") &&
           __builtin_cpu_supports("popcnt") && __builtin_cpu_supports("ssse3") &&
           __builtin_cpu_supports("sse4.1");
}
#endif

/* A native batch keeps timer and language-boundary overhead outside each
 * permutation. All profiles start from the same 100 public test words. */
int keccak_x4_batch(uint64_t *state, unsigned count);
int keccak_x4_batch(uint64_t *state, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        QPN_MLKEM_INTERNAL(_keccakf1600x4_permute)(state);
    }
    return 0;
}

#ifdef QPN_TEST_FORWARD_NTT
int forward_ntt(int16_t *p);
__attribute__((noinline)) int forward_ntt(int16_t *p) { return mlk_ntt_native(p); }

int forward_ntt_batch(int16_t *output, const int16_t *input, unsigned count);
int forward_ntt_batch(int16_t *output, const int16_t *input, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        memcpy(output, input, 256 * sizeof(int16_t));
        const int result = forward_ntt(output);
        if (result != 0) return result;
    }
    return 0;
}

#ifdef QPN_TEST_COUNT_NTT
unsigned long observed_ntt_calls(void);
unsigned long observed_ntt_calls(void) { return qpn_test_ntt_calls; }
#endif

int verify_twiddles(void);
int verify_twiddles(void)
{
    int16_t lanes[8];
    for (unsigned k = 1; k < 128; ++k) {
        __m128i z = _mm_set1_epi16(QPN_NTT_ROOTS[k]);
        __m128i scale = _mm_set1_epi16(QPN_NTT_AUX[k]);
        for (int start = -32768; start < 32768; start += 8) {
            for (int j = 0; j < 8; ++j) lanes[j] = (int16_t)(start + j);
            __m128i input = _mm_loadu_si128((const __m128i_u *)lanes);
            _mm_storeu_si128((__m128i_u *)lanes, qpn_ntt_twiddle(input, z, scale));
            for (int j = 0; j < 8; ++j) {
                int exact = ((start + j) * qpn_ntt_roots[k]) % 3329;
                if (exact > 1664) exact -= 3329;
                if (exact < -1664) exact += 3329;
#ifdef QPN_TEST_MONTGOMERY_NTT
                if (lanes[j] < -2496 || lanes[j] > 2496 ||
                    (lanes[j] - exact) % 3329 != 0) return 0;
#else
                if (lanes[j] != exact) return 0;
#endif
            }
        }
    }
    return 1;
}
#endif
