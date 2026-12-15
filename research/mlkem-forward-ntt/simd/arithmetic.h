/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_SIMD_ARITHMETIC_H
#define QPN_SIMD_ARITHMETIC_H
#include <stdint.h>

int forward_ntt(int16_t p[256]);
int forward_ntt_batch(int16_t out[256], const int16_t in[256], unsigned count);
#ifdef QPN_NORMALIZE
void qpn_canonical(int16_t p[256]);
void qpn_tomont(int16_t p[256]);
#endif
void qpn_inverse(int16_t p[256]);
void qpn_cache(int16_t out[128], const int16_t p[256]);
void qpn_dot(int16_t out[256], const int16_t *a, const int16_t *b,
             const int16_t *cached, unsigned rank);
#endif
