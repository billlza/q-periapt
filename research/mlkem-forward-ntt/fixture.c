/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Both test libraries use the shipping C bridge. Only the arithmetic profile
 * of the candidate library changes. The wrappers give ctypes one signature
 * across the three parameter sets, and only the harness exports them. */
#ifdef QPN_TEST_UPSTREAM_AVX2
#define QPN_MLKEM_BUILD_NATIVE_X86_64
#else
#define QPN_MLKEM_BUILD_PORTABLE
#endif
#ifdef QPN_TEST_FORWARD_NTT
#define MLK_CONFIG_FILE "config.h"
#else
#define MLK_CONFIG_FILE "mlkem_config.h"
#endif
#include "mlkem_bridge.c"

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

#ifdef QPN_TEST_FORWARD_NTT
int forward_ntt(int16_t *p);
int forward_ntt(int16_t *p) { return mlk_ntt_native(p); }

#ifdef QPN_TEST_COUNT_NTT
unsigned long observed_ntt_calls(void);
unsigned long observed_ntt_calls(void) { return qpn_test_ntt_calls; }
#endif

int verify_twiddles(void);
int verify_twiddles(void)
{
    int16_t lanes[8];
    for (unsigned k = 1; k < 128; ++k) {
        __m128i z = _mm_set1_epi16(qpn_ntt_roots[k]);
        __m128i scale = _mm_set1_epi16(qpn_ntt_scales[k]);
        for (int start = -32768; start < 32768; start += 8) {
            for (int j = 0; j < 8; ++j) lanes[j] = (int16_t)(start + j);
            __m128i input = _mm_loadu_si128((const __m128i_u *)lanes);
            _mm_storeu_si128((__m128i_u *)lanes, qpn_ntt_twiddle(input, z, scale));
            for (int j = 0; j < 8; ++j) {
                int exact = ((start + j) * qpn_ntt_roots[k]) % 3329;
                if (exact > 1664) exact -= 3329;
                if (exact < -1664) exact += 3329;
                if (lanes[j] != exact) return 0;
            }
        }
    }
    return 1;
}
#endif
